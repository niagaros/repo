"""
auditor_handler.py

Issue #266 ("Invite Auditors") — Settings -> Auditors module.

Scope for this MVP pass (matching the acceptance-criteria-first approach
already used for #269 and #265): the 5 literal Given/When/Then criteria
from the PVA are built and tested here. The much larger "Proposed
Solution" list (formal auditor profiles/types, watermarked downloads,
document version control, comment threads, SSO for auditors, Trust
Center / Questionnaire Automation / Ticketing System integrations, ...)
is explicitly out of scope — see the Eindverslag's afbakening.

Auditors are deliberately NOT rows in `users` — see the comment at the
top of migrations/007_audit_engagements.sql for why. They still log in
through the same Cognito pool as everyone else (hence reusing
_get_authenticated_email from team_handler), but are recognized purely
by email against engagement_auditors, never joining an organization.

Registered on API Gateway `hzf92ft6j7` since 6 October 2026, together
with team_handler — one deployment package, two functions. The routes
and the settings are in docs/internal/architecture/aws/
onboarding_lambda_deploy.md. The uitrol is manual, so a change to this
file is not live until that package is rebuilt and uploaded.
"""
import hashlib
import json
import logging
from datetime import date

from config.database import Database
from api.team_handler import _get_authenticated_email, _get_caller, _route_path

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def _response(status: int, body: dict) -> dict:
    return {"statusCode": status, "body": json.dumps(body)}


def _evidence_digest(payload: dict) -> str:
    """
    Issue #269, acceptance criterion #5: a configuration snapshot must be
    "retrievable and verifiable". Retrieval was already there; this is the
    verifiable half.

    The digest is taken over a canonical serialization of the payload, so
    that an auditor holding the file can recompute it and get the same
    answer: keys sorted, no whitespace between tokens, UTF-8 bytes. The
    digest field itself is never part of its own input.

    What this does and does not prove is worth stating plainly, because
    the difference matters to the person reading the evidence. It proves
    that a file has not been altered since it was retrieved: the same
    digest is written into the engagement activity log at retrieval time,
    so an auditor can hold their file against a record they did not write.
    It does not prove that the platform reported the truth at that moment,
    because the platform produced both the file and the record. Closing
    that second gap needs a signature from a key the platform cannot forge
    on its own behalf — KMS asymmetric signing — which is a recommendation,
    not part of this change.
    """
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# Issue #266, framework-specific audits: the frameworks an auditor can choose. The keys are the framework page names
# in frontend/public (iso27001.html, ...) and match FRAMEWORK_GROUPS in nav.js and AUDITOR_FRAMEWORKS in
# get-dashboard-data (a unit test keeps the three in step). Grouped the same way as the menu.
AUDIT_FRAMEWORKS = [
    {"group": "Security standards", "items": [
        ("iso27001", "ISO 27001"), ("nist_csf", "NIST CSF 2.0"), ("nist_800_53", "NIST 800-53"),
        ("cis_controls", "CIS Controls v8.1"), ("cis_benchmark", "CIS AWS Benchmark"), ("soc2", "SOC 2"),
        ("csa_ccm", "CSA CCM"), ("c5", "BSI C5"),
    ]},
    {"group": "Privacy", "items": [
        ("gdpr", "GDPR"), ("iso27701", "ISO 27701"), ("iso27018", "ISO 27018"),
        ("nist_privacy", "NIST Privacy Framework"), ("sspa", "Microsoft SSPA"),
    ]},
    {"group": "AI", "items": [
        ("iso42001", "ISO 42001"), ("eu_ai_act", "EU AI Act"), ("nist_ai_rmf", "NIST AI RMF"),
    ]},
    {"group": "Cloud & SaaS", "items": [
        ("iso27017", "ISO 27017"), ("aws_ftr", "AWS FTR"), ("mvsp", "MVSP"), ("fedramp", "FedRAMP Moderate"),
    ]},
    {"group": "Sector & region", "items": [
        ("nis2", "NIS2"), ("dora", "DORA"), ("tisax", "TISAX"), ("hipaa", "HIPAA"), ("hitrust", "HITRUST CSF"),
        ("pci_dss", "PCI DSS 4.0"), ("cri_profile", "CRI Profile"), ("nydfs", "NYDFS (23 NYCRR 500)"),
    ]},
]
AUDIT_FRAMEWORK_KEYS = {key for g in AUDIT_FRAMEWORKS for key, _ in g["items"]}


def _framework_catalog(selected: list) -> list:
    chosen = set(selected)
    return [
        {"group": g["group"], "items": [{"key": k, "name": n, "selected": k in chosen} for k, n in g["items"]]}
        for g in AUDIT_FRAMEWORKS
    ]


def _get_auditor(event: dict, db: Database) -> dict | None:
    """
    Issue #266, acceptance criterion #3's actual mechanism: an auditor's
    access is resolved fresh on every call from
    Database.get_active_engagement_for_auditor (end_date >= CURRENT_DATE),
    not from a stored grant. The moment an engagement closes, the very
    next request from that auditor simply stops matching here — no
    separate revocation step needed, the same pattern as issue #265 AC5's
    deactivated-member check in team_handler._get_caller.
    """
    email = _get_authenticated_email(event)
    if not email:
        return None
    engagement = db.get_active_engagement_for_auditor(email)
    if not engagement:
        return None
    return {"email": email, "engagement": engagement}


def handle_create_engagement(event: dict, db: Database) -> dict:
    """
    Issue #266, acceptance criterion #1 — the write side: an admin
    defines an engagement's scope up front as a set of the organization's
    own, already-connected cloud accounts (the same real entity the
    shared-dashboard fix uses), and assigns the auditors who may see it.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can create audit engagements"})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid JSON body"})

    name = (body.get("name") or "").strip()
    end_date = (body.get("end_date") or "").strip()
    cloud_account_ids = body.get("cloud_account_ids") or []
    auditor_emails = [e.strip().lower() for e in (body.get("auditor_emails") or []) if e.strip()]

    if not name:
        return _response(400, {"error": "name is required"})
    if not end_date:
        return _response(400, {"error": "end_date is required"})
    # The database already refuses an end_date before the start date
    # (CHECK end_date >= start_date in migration 007), but letting it get
    # that far turns a mistyped date into a 500 with "internal server
    # error" — the caller is told the server broke when in fact their
    # input was wrong, and has no way to work out what to change. The
    # first real use on production hit exactly this: a date entered as
    # dd/mm in a browser running mm/dd silently became a date in the past.
    try:
        parsed_end_date = date.fromisoformat(end_date)
    except ValueError:
        return _response(400, {"error": "end_date must be a date in YYYY-MM-DD format"})
    if parsed_end_date < date.today():
        return _response(400, {"error": "end_date cannot be in the past"})
    if not cloud_account_ids:
        return _response(400, {"error": "at least one cloud_account_id is required"})
    if not auditor_emails:
        return _response(400, {"error": "at least one auditor_email is required"})

    # Scoped to this organization's own accounts, same guard used when
    # sharing a dashboard — prevents scoping an engagement to another
    # organization's cloud account by guessing its id.
    org_account_ids = {a["id"] for a in db.list_organization_cloud_accounts(caller["organization_id"])}
    unknown = [cid for cid in cloud_account_ids if cid not in org_account_ids]
    if unknown:
        return _response(404, {"error": "one or more cloud accounts not found in your organization"})

    engagement_id = db.create_audit_engagement(
        organization_id=caller["organization_id"], name=name, end_date=end_date,
        created_by=caller["id"], cloud_account_ids=cloud_account_ids, auditor_emails=auditor_emails,
    )
    logger.info(f"Audit engagement created: {engagement_id} by {caller['email']}")
    return _response(201, {"engagement_id": engagement_id, "name": name, "end_date": end_date})


def handle_list_engagements(event: dict, db: Database) -> dict:
    """Admin-only view of this organization's own engagements."""
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can view audit engagements"})

    engagements = db.list_organization_engagements(caller["organization_id"])
    return _response(200, {"engagements": engagements})


def handle_close_engagement(event: dict, db: Database, engagement_id: str) -> dict:
    """
    Issue #266 — end an engagement before its agreed end date.

    Criterion 3 already covers access expiring on the end date. This is the
    other direction, and it was missing: an engagement could be created but
    never ended, so a mistake could not be undone.

    The ownership check runs first, for the same reason as everywhere else
    on this side: without it an admin of one organization could close
    another organization's audit with a guessed id.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can close audit engagements"})

    engagement = db.get_engagement(engagement_id, caller["organization_id"])
    if not engagement:
        return _response(404, {"error": "engagement not found in your organization"})

    # An engagement that has run its end date is already over; recording it as
    # "ended early" would put a decision in the audit trail that nobody made.
    # The interface only offers the button on an active engagement, but the
    # route has to hold that line too.
    try:
        if date.fromisoformat(str(engagement["end_date"])) < date.today():
            return _response(409, {"error": "this engagement has already expired"})
    except ValueError:
        pass

    if not db.close_engagement(engagement_id, caller["organization_id"]):
        return _response(409, {"error": "this engagement is already closed"})

    # Recorded in the organization's own audit log rather than the engagement
    # activity log: that one tracks what auditors did, and this is an action
    # by an administrator.
    db.log_audit_event(
        organization_id=caller["organization_id"], actor_user_id=caller["id"],
        action="engagement_closed",
        details={"engagement_id": engagement_id, "name": engagement["name"]},
    )
    logger.info(f"Engagement closed early: {engagement_id} by {caller['id']}")
    return _response(200, {"engagement_id": engagement_id, "closed": True})


def handle_auditor_session(event: dict, db: Database) -> dict:
    """
    Answers one question, cheaply and without recording anything: does the
    caller have a running engagement?

    The frontend has to ask this on every page load, because it decides
    where someone belongs after signing in — an auditor is not a member of
    the audited organization and has no business on its dashboard. Asking
    /auditor/scope for that answer is what the routing did at first, and it
    cost an extra "login" row on every visit: that route records one, by
    design, as the single place a visit to the portal is counted. Two
    callers, two rows, one visit. In an audit trail that is not a cosmetic
    problem, so the question gets its own route and this one logs nothing.

    Deliberately no detail in the answer. Whoever asks has not been placed
    yet, so anything beyond yes-or-no would be handing out the audited
    organization's particulars before establishing who is asking.
    """
    auditor = _get_auditor(event, db)
    if not auditor:
        return _response(401, {"error": "unauthorized"})
    return _response(200, {"has_engagement": True})


def handle_auditor_view_scope(event: dict, db: Database) -> dict:
    """
    Issue #266, acceptance criterion #1 — the read side, from the
    auditor's own point of view: only the cloud accounts in their active
    engagement's scope are returned. A closed engagement (AC3) or an
    email with no engagement at all both simply produce 401 here — there
    is nothing further to reject once _get_auditor already returned None.

    Also where "login" activity is logged for acceptance criterion #5
    ("all logins, downloads, comments, and evidence requests are
    displayed"). This is the one call the auditor portal always makes on
    load, so it's the natural single place to count as "logged in" —
    logging it in every other auditor-facing handler too would count one
    visit to the portal as several separate logins.
    """
    auditor = _get_auditor(event, db)
    if not auditor:
        return _response(401, {"error": "unauthorized"})

    engagement_id = auditor["engagement"]["id"]
    scope = db.list_engagement_scope(engagement_id)
    frameworks = db.list_engagement_frameworks(engagement_id)
    db.log_engagement_activity(engagement_id, auditor["email"], "login")
    return _response(200, {"engagement": auditor["engagement"], "scope": scope, "frameworks": frameworks})


def handle_auditor_frameworks(event: dict, db: Database) -> dict:
    """Issue #266, framework-specific audits: the frameworks the auditor can choose, with their current choice.
    Reading the catalogue is not recorded; it only lists framework names, nothing about the organization."""
    auditor = _get_auditor(event, db)
    if not auditor:
        return _response(401, {"error": "unauthorized"})
    selected = db.list_engagement_frameworks(auditor["engagement"]["id"])
    return _response(200, {"selected": selected, "catalog": _framework_catalog(selected)})


def handle_select_frameworks(event: dict, db: Database) -> dict:
    """Issue #266: the auditor picks the frameworks they audit. Only those framework pages open for them, read-only,
    and only for the cloud accounts in the engagement's scope (enforced by the dashboard API). The change is written
    to the engagement's activity log, so the organization sees what the auditor chose and when."""
    auditor = _get_auditor(event, db)
    if not auditor:
        return _response(401, {"error": "unauthorized"})
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid JSON body"})
    keys = body.get("frameworks")
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
        return _response(400, {"error": "frameworks must be a list of framework keys"})
    keys = [k.strip().lower() for k in keys]
    unknown = sorted({k for k in keys if k not in AUDIT_FRAMEWORK_KEYS})
    if unknown:
        return _response(400, {"error": "unknown framework: " + ", ".join(unknown[:5])})

    engagement_id = auditor["engagement"]["id"]
    before, selected = db.set_engagement_frameworks(engagement_id, keys, auditor["email"])
    if selected != before:
        db.log_engagement_activity(
            engagement_id, auditor["email"], "frameworks_selected",
            details={"frameworks": selected,
                     "added": sorted(set(selected) - set(before)),
                     "removed": sorted(set(before) - set(selected))},
        )
    return _response(200, {"selected": selected, "catalog": _framework_catalog(selected)})


def handle_auditor_view_audit_log(event: dict, db: Database) -> dict:
    """
    Issue #265, acceptance criterion 6 — the auditor-facing half.

    The criterion asks for role and permission changes to be available with
    timestamps and actor information. The admin side of that was built with
    #265; the auditor side could not be, because the auditor role did not
    exist yet. With #266 it does, and this is the route between them.

    It is the most obvious piece of evidence there is for the thing an
    auditor actually comes to assess: whether access inside an organization
    is governed. Withholding it while handing over a compliance score would
    be an odd division.

    **A deliberate widening, and the reason for it.** Everything else an
    auditor can reach is scoped to the cloud accounts in their engagement.
    This is not: the log is organization-wide and names colleagues, their
    roles and when they were deactivated. There is no sensible way to scope
    a record of access governance to a cloud account — access is not held
    per account. The organization invited this auditor to examine exactly
    this, so the engagement is taken as the consent. It remains a privacy
    judgement rather than a technical one, and is flagged as such for the
    client.

    Reading it is recorded, like every other auditor action (criterion 4).
    """
    auditor = _get_auditor(event, db)
    if not auditor:
        return _response(401, {"error": "unauthorized"})

    engagement_id = auditor["engagement"]["id"]
    entries = db.get_audit_log(auditor["engagement"]["organization_id"])
    db.log_engagement_activity(engagement_id, auditor["email"], "audit_log_viewed")
    return _response(200, {"entries": entries})


def handle_request_evidence(event: dict, db: Database) -> dict:
    """Issue #266, acceptance criterion #2 — an auditor requests one more
    of the organization's cloud accounts be added to their scope."""
    auditor = _get_auditor(event, db)
    if not auditor:
        return _response(401, {"error": "unauthorized"})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid JSON body"})

    cloud_account_id = (body.get("cloud_account_id") or "").strip()
    if not cloud_account_id:
        return _response(400, {"error": "cloud_account_id is required"})

    # Same guard as handle_create_engagement / handle_share_resource:
    # without this, an auditor could request (and an admin could then
    # unknowingly approve) access to an id that isn't a real account in
    # this organization at all — silently in this stand-in's SQLite
    # tables, or as a foreign-key violation in real Postgres, neither of
    # which is a useful failure mode for either side.
    org_account_ids = {a["id"] for a in db.list_organization_cloud_accounts(auditor["engagement"]["organization_id"])}
    if cloud_account_id not in org_account_ids:
        return _response(404, {"error": "cloud account not found in this engagement's organization"})

    engagement_id = auditor["engagement"]["id"]
    request_id = db.create_evidence_request(engagement_id, auditor["email"], cloud_account_id)
    db.log_engagement_activity(
        engagement_id, auditor["email"], "evidence_requested",
        details={"cloud_account_id": cloud_account_id},
    )
    return _response(201, {"request_id": request_id})


def handle_list_evidence_requests(event: dict, db: Database, engagement_id: str) -> dict:
    """Admin-only — reviewing an engagement's pending/resolved requests."""
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can view evidence requests"})

    # Without this, an admin from a different organization could pass
    # this organization's engagement_id and read its evidence requests —
    # list_evidence_requests itself has no organization scoping.
    if not db.get_engagement(engagement_id, caller["organization_id"]):
        return _response(404, {"error": "engagement not found in your organization"})

    requests = db.list_evidence_requests(engagement_id)
    return _response(200, {"requests": requests})


def handle_resolve_evidence_request(event: dict, db: Database, engagement_id: str, request_id: str) -> dict:
    """
    Issue #266, acceptance criterion #2 — the approval side. Approving
    grows the auditor's scope by exactly the one requested account (see
    Database.resolve_evidence_request); denying changes nothing.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can resolve evidence requests"})

    # Same guard as handle_list_evidence_requests — without it, an admin
    # from a different organization could approve or deny another
    # organization's evidence request outright.
    if not db.get_engagement(engagement_id, caller["organization_id"]):
        return _response(404, {"error": "engagement not found in your organization"})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid JSON body"})

    approve = body.get("approve")
    if not isinstance(approve, bool):
        return _response(400, {"error": "body must include a boolean 'approve' field"})

    resolved = db.resolve_evidence_request(request_id, engagement_id, approve)
    if not resolved:
        return _response(404, {"error": "request not found or already resolved"})
    return _response(200, {"request_id": request_id, "approved": approve})


def handle_download_evidence(event: dict, db: Database, cloud_account_id: str) -> dict:
    """
    Issue #266, acceptance criterion #4 — every download is logged —
    and issue #269, acceptance criterion #5 — the retrieved snapshot is
    verifiable, through a SHA-256 digest that goes out with the response
    and into the activity log (see _evidence_digest).
    "Evidence" for this MVP pass is the account's own compliance data,
    the same real data #269 already scans and stores — not a fabricated
    document — and only ever the account itself, never findings for
    accounts outside engagement_scope.
    """
    auditor = _get_auditor(event, db)
    if not auditor:
        return _response(401, {"error": "unauthorized"})

    engagement_id = auditor["engagement"]["id"]
    if not db.is_cloud_account_in_engagement_scope(engagement_id, cloud_account_id):
        return _response(403, {"error": "this cloud account is not in your engagement's approved scope"})

    # The evidence is read before the retrieval is logged, not after. The
    # log is the auditor's counterpart to the file they are holding, so it
    # has to carry that file's digest — and a retrieval that failed on the
    # way out should not stand in the log as though it had succeeded.
    account = db.get_cloud_account_compliance(cloud_account_id)
    payload = {"cloud_account_id": cloud_account_id, "compliance_score": account}
    digest = _evidence_digest(payload)

    db.log_engagement_activity(
        engagement_id, auditor["email"], "evidence_downloaded",
        details={"cloud_account_id": cloud_account_id, "evidence_sha256": digest},
    )
    return _response(200, {**payload, "evidence_sha256": digest})


def handle_view_engagement_activity(event: dict, db: Database, engagement_id: str) -> dict:
    """Issue #266, acceptance criterion #5 — admin-facing activity
    dashboard: every login, download, and evidence request for one
    engagement, in one place."""
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can view auditor activity"})

    # Same guard as the evidence-request handlers — get_engagement_activity
    # has no organization scoping of its own, so without this an admin
    # from a different organization could read another organization's
    # full login/download/request history by guessing its engagement_id.
    if not db.get_engagement(engagement_id, caller["organization_id"]):
        return _response(404, {"error": "engagement not found in your organization"})

    entries = db.get_engagement_activity(engagement_id)
    return _response(200, {"entries": entries})


def lambda_handler(event, context):
    """
    Proposed routes, same not-yet-deployed status as team_handler.py.

        POST   /auditors/engagements                          -> handle_create_engagement
        GET    /auditors/engagements                           -> handle_list_engagements
        GET    /auditors/engagements/{engagement_id}/requests  -> handle_list_evidence_requests
        PATCH  /auditors/engagements/{engagement_id}/requests/{request_id} -> handle_resolve_evidence_request
        DELETE /auditors/engagements/{engagement_id}           -> handle_close_engagement
        GET    /auditors/engagements/{engagement_id}/activity  -> handle_view_engagement_activity
        GET    /auditor/session                                -> handle_auditor_session
        GET    /auditor/scope                                  -> handle_auditor_view_scope
        GET    /auditor/frameworks                             -> handle_auditor_frameworks
        POST   /auditor/frameworks                             -> handle_select_frameworks (PUT also accepted;
                                                                  the API CORS setting allows POST, not PUT)
        GET    /auditor/audit-log                              -> handle_auditor_view_audit_log
        POST   /auditor/evidence-requests                      -> handle_request_evidence
        GET    /auditor/evidence/{cloud_account_id}            -> handle_download_evidence
    """
    method = event.get("requestContext", {}).get("http", {}).get("method", "")
    path   = _route_path(event)
    params = event.get("pathParameters") or {}

    db = None
    try:
        db = Database()

        if method == "POST" and path.rstrip("/") == "/auditors/engagements":
            return handle_create_engagement(event, db)
        if method == "GET" and path.rstrip("/") == "/auditors/engagements":
            return handle_list_engagements(event, db)
        if method == "GET" and path.rstrip("/") == "/auditor/session":
            return handle_auditor_session(event, db)
        if method == "GET" and path.rstrip("/") == "/auditor/scope":
            return handle_auditor_view_scope(event, db)
        if method == "GET" and path.rstrip("/") == "/auditor/frameworks":
            return handle_auditor_frameworks(event, db)
        if method in ("PUT", "POST") and path.rstrip("/") == "/auditor/frameworks":
            return handle_select_frameworks(event, db)
        if method == "GET" and path.rstrip("/") == "/auditor/audit-log":
            return handle_auditor_view_audit_log(event, db)
        if method == "POST" and path.rstrip("/") == "/auditor/evidence-requests":
            return handle_request_evidence(event, db)
        if method == "GET" and path.startswith("/auditor/evidence/"):
            return handle_download_evidence(event, db, params.get("cloud_account_id", ""))
        if method == "GET" and path.startswith("/auditors/engagements/") and path.endswith("/requests"):
            return handle_list_evidence_requests(event, db, params.get("engagement_id", ""))
        if method == "PATCH" and "/requests/" in path:
            return handle_resolve_evidence_request(
                event, db, params.get("engagement_id", ""), params.get("request_id", ""),
            )
        if method == "DELETE" and path.startswith("/auditors/engagements/"):
            return handle_close_engagement(event, db, params.get("engagement_id", ""))
        if method == "GET" and path.startswith("/auditors/engagements/") and path.endswith("/activity"):
            return handle_view_engagement_activity(event, db, params.get("engagement_id", ""))

        return _response(404, {"error": f"no route for {method} {path}"})

    except Exception as e:
        # Full detail goes to the logs only — returning str(e) to the
        # caller risks leaking internal details (e.g. database error
        # messages can include column/constraint names).
        logger.error(f"auditor_handler: unhandled error — {e}", exc_info=True)
        return _response(500, {"error": "internal server error"})
    finally:
        if db:
            db.close()
