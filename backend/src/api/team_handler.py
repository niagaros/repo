import json
import logging
import re

import boto3

from config.database import Database
from auth.cognito_admin import terminate_all_sessions

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Roles match the PVA's own Step 2 wording (#265) exactly: Admin, Security,
# Compliance, Viewer. Anything beyond these four (custom roles, permission
# inheritance, ...) is explicitly out of scope for this first pass.
VALID_ROLES = {"admin", "security", "compliance", "viewer"}

# First and last name are required for every person (invite, profile), so people can be listed by name.
_NAME_BAD = re.compile(r"[<>\x00-\x1f\x7f]")


def clean_name(value, label):
    """A first or last name as typed: trimmed, 1-100 characters, at least one letter, no markup."""
    v = " ".join(str(value or "").split())
    if not v:
        return None, f"{label} is required"
    if len(v) > 100 or _NAME_BAD.search(v) or not any(ch.isalpha() for ch in v):
        return None, f"{label} must be 1-100 characters and contain letters"
    return v, None


def _response(status: int, body: dict) -> dict:
    return {"statusCode": status, "body": json.dumps(body)}


def _get_authenticated_email(event: dict) -> str | None:
    """
    Every route on this API (see docs/internal/architecture/aws/
    api_inventory.md) has AuthorizationType "NONE" at the API Gateway
    level, so validation happens here instead, the same way the existing
    profile-handler / github-oauth-handler Lambdas do it (confirmed with
    Daniil Sokolov, who built those): no JWKS, no shared auth module —
    each Lambda hands the caller's access token straight to Cognito's own
    GetUser API and lets Cognito verify the signature, expiry, and
    revocation status itself. Only boto3 is needed; nothing to bundle.

    Deliberately uses the *access* token, not the ID token — GetUser only
    accepts access tokens, and the frontend already sends
    session.tokens.accessToken (see useRequireAuth.ts), matching what the
    other settings pages send today.

    Returns None on absolutely any failure (missing header, malformed
    token, expired/revoked/invalid token, Cognito unreachable) — the
    caller always turns that into a 401, never a crash. No extra IAM
    permissions needed on this Lambda's role: GetUser authorizes itself
    with the token it's given, not with the caller's identity.
    """
    headers = event.get("headers") or {}
    auth_header = headers.get("Authorization") or headers.get("authorization") or ""
    if not auth_header.startswith("Bearer "):
        return None
    token = auth_header[len("Bearer "):].strip()
    if not token:
        return None

    try:
        cognito = boto3.client("cognito-idp")
        resp = cognito.get_user(AccessToken=token)
        for attr in resp["UserAttributes"]:
            if attr["Name"] == "email":
                return attr["Value"]
        return None
    except Exception as e:
        logger.warning(f"team_handler: token validation failed — {e}")
        return None


def _get_caller(event: dict, db: Database) -> dict | None:
    """
    Issue #265, acceptance criterion #5's actual mechanism: rejecting a
    deactivated user here (not just on shared-resource endpoints, but on
    every single endpoint that resolves a caller through this function)
    is what makes "access is updated automatically based on current
    membership" true — the moment someone is offboarded, every one of
    their existing tokens stops working everywhere, not just for shared
    resources. Previously this only checked *whether* a user row existed,
    not whether it was still active — a deactivated admin could still act
    as one for as long as their Cognito session lasted.
    """
    email = _get_authenticated_email(event)
    if not email:
        return None
    user = db.get_user_by_email(email)
    if not user or user["status"] != "active":
        return None
    return user


def handle_list_team(event: dict, db: Database) -> dict:
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})

    members = db.get_organization_members(caller["organization_id"])
    invites = db.list_pending_invites(caller["organization_id"])
    org     = db.get_organization(caller["organization_id"])
    names   = db.get_user_names(caller["email"])
    return _response(200, {
        "members": members,
        "pending_invites": invites,
        "mfa_required": org["mfa_required"] if org else False,
        # Who is asking: the app uses this to ask for a missing first/last name after sign-in.
        "me": {"email": caller["email"], "role": caller["role"], **names,
               "name_required": not (names["first_name"] and names["last_name"])},
    })


def handle_update_mfa_policy(event: dict, db: Database) -> dict:
    """Issue #265, acceptance criterion #3 — the policy half."""
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can change the MFA policy"})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid JSON body"})

    if "required" not in body or not isinstance(body["required"], bool):
        return _response(400, {"error": "body must include a boolean 'required' field"})

    db.set_organization_mfa_policy(caller["organization_id"], body["required"])
    db.log_audit_event(
        organization_id=caller["organization_id"], actor_user_id=caller["id"],
        action="mfa_policy_changed", details={"required": body["required"]},
    )
    return _response(200, {"mfa_required": body["required"]})


def handle_invite_member(event: dict, db: Database) -> dict:
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can invite team members"})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid JSON body"})

    email = (body.get("email") or "").strip().lower()
    role  = (body.get("role")  or "viewer").strip().lower()

    if not email or "@" not in email:
        return _response(400, {"error": "a valid email is required"})
    if role not in VALID_ROLES:
        return _response(400, {"error": f"role must be one of {sorted(VALID_ROLES)}"})
    first_name, problem = clean_name(body.get("first_name"), "First name")
    if problem:
        return _response(400, {"error": problem})
    last_name, problem = clean_name(body.get("last_name"), "Last name")
    if problem:
        return _response(400, {"error": problem})

    try:
        invite_id = db.create_team_invite(
            organization_id=caller["organization_id"],
            email=email, role=role, invited_by=caller["id"],
            first_name=first_name, last_name=last_name,
        )
    except Exception as e:
        # Covers the UNIQUE (organization_id, email) constraint — psycopg2's
        # exact exception class depends on the driver version, so this is
        # deliberately broad rather than importing psycopg2.errors here.
        if "duplicate key" in str(e).lower() or "unique" in str(e).lower():
            return _response(409, {"error": f"{email} is already invited or a member"})
        raise

    db.log_audit_event(
        organization_id=caller["organization_id"], actor_user_id=caller["id"],
        action="invite_created", details={"email": email, "role": role},
    )
    logger.info(f"Team invite created: {invite_id} for {email} by {caller['email']}")
    return _response(201, {"invite_id": invite_id, "email": email, "role": role,
                           "first_name": first_name, "last_name": last_name})


def handle_accept_invite(event: dict, db: Database) -> dict:
    """
    Issue #265, acceptance criterion #1. Meant to be called once,
    automatically, right after login (see useRequireAuth.ts) — not
    something the user clicks. A no-op (200, accepted: False) when there
    was nothing to accept, so it's always safe to call.
    """
    email = _get_authenticated_email(event)
    if not email:
        return _response(401, {"error": "unauthorized"})

    caller = db.get_user_by_email(email)
    if not caller:
        return _response(404, {"error": "user not found"})

    result = db.accept_pending_invite(caller["id"], email)
    if result is None:
        return _response(200, {"accepted": False})

    # Self-service action — actor and target are the same person, there's
    # no admin "doing" this to log as a separate actor.
    db.log_audit_event(
        organization_id=result["organization_id"], actor_user_id=caller["id"],
        action="invite_accepted", target_user_id=caller["id"],
        details={"role": result["role"]},
    )
    return _response(200, {"accepted": True, **result})


def handle_revoke_invite(event: dict, db: Database, invite_id: str) -> dict:
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can revoke invites"})

    revoked_email = db.revoke_team_invite(invite_id, caller["organization_id"])
    if not revoked_email:
        return _response(404, {"error": "invite not found or already resolved"})

    db.log_audit_event(
        organization_id=caller["organization_id"], actor_user_id=caller["id"],
        action="invite_revoked", details={"email": revoked_email},
    )
    return _response(200, {"revoked": invite_id})


def handle_update_role(event: dict, db: Database, user_id: str) -> dict:
    """Issue #265, acceptance criterion #2."""
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can change roles"})
    if user_id == caller["id"]:
        return _response(400, {"error": "you cannot change your own role"})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid JSON body"})

    new_role = (body.get("role") or "").strip().lower()
    if new_role not in VALID_ROLES:
        return _response(400, {"error": f"role must be one of {sorted(VALID_ROLES)}"})

    updated = db.update_user_role(user_id, caller["organization_id"], new_role)
    if not updated:
        return _response(404, {"error": "user not found in your organization"})

    db.log_audit_event(
        organization_id=caller["organization_id"], actor_user_id=caller["id"],
        action="role_changed", target_user_id=user_id, details={"new_role": new_role},
    )
    # The actor is logged by id, not by email address. Who did it is already
    # recorded in the audit log above, with far better access control around
    # it than CloudWatch has; repeating the address here would scatter a
    # customer's personal data across log retention as well.
    logger.info(f"Role changed: {user_id} -> {new_role} by {caller['id']}")
    return _response(200, {"user_id": user_id, "role": new_role})


def handle_deactivate_member(event: dict, db: Database, user_id: str) -> dict:
    """
    Issue #265, acceptance criterion #4: "access is revoked, active
    sessions are terminated, and owned resources are reassigned." There's
    no "pick a successor" UI in this pass, so any cloud_accounts the
    departing member owned transfer to the admin doing the offboarding —
    the simplest safe default, not a real ownership-transfer workflow.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can remove team members"})
    if user_id == caller["id"]:
        return _response(400, {"error": "you cannot deactivate your own account"})

    target = db.get_user_by_id(user_id, caller["organization_id"])
    if not target:
        return _response(404, {"error": "user not found in your organization"})

    db.deactivate_user(user_id, caller["organization_id"])
    reassigned = db.reassign_owned_cloud_accounts(target["email"], caller["email"])
    sessions_terminated = terminate_all_sessions(target["cognito_sub"])

    db.log_audit_event(
        organization_id=caller["organization_id"], actor_user_id=caller["id"],
        action="member_offboarded", target_user_id=user_id,
        details={"reassigned_cloud_accounts": reassigned, "sessions_terminated": sessions_terminated},
    )
    return _response(200, {
        "deactivated": user_id,
        "reassigned_cloud_accounts": reassigned,
        "sessions_terminated": sessions_terminated,
    })


def handle_list_organization_cloud_accounts(event: dict, db: Database) -> dict:
    """
    Backs the "pick an account to share" dropdown in Team settings.
    Admin-only, same as sharing itself — a non-admin has no use for this
    list since they can't act on it.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can view connected cloud accounts"})

    accounts = db.list_organization_cloud_accounts(caller["organization_id"])
    return _response(200, {"accounts": accounts})


def handle_share_resource(event: dict, db: Database) -> dict:
    """
    Issue #265, acceptance criterion #5 — admin shares a dashboard.

    Shares a real dashboard for one of the organization's own connected
    cloud accounts (niagaros-dashboard.html?account_id=<cloud_account_id>)
    rather than an arbitrary free-text label with nothing behind it.
    cloud_account_id is checked against this organization's own accounts
    (via list_organization_cloud_accounts) so one org can't share — or
    even probe the existence of — another org's cloud account by
    guessing its id.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can share resources"})

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid JSON body"})

    cloud_account_id = (body.get("cloud_account_id") or "").strip()
    if not cloud_account_id:
        return _response(400, {"error": "cloud_account_id is required"})

    accounts = db.list_organization_cloud_accounts(caller["organization_id"])
    account = next((a for a in accounts if a["id"] == cloud_account_id), None)
    if not account:
        return _response(404, {"error": "cloud account not found in your organization"})

    resource_name = account["account_name"] or account["account_id"]
    resource_id = db.create_shared_resource(caller["organization_id"], resource_name, caller["id"], cloud_account_id)
    db.log_audit_event(
        organization_id=caller["organization_id"], actor_user_id=caller["id"],
        action="resource_shared", details={"resource_name": resource_name},
    )
    return _response(201, {"resource_id": resource_id, "resource_name": resource_name, "cloud_account_id": cloud_account_id})


def handle_list_shared_resources(event: dict, db: Database) -> dict:
    """
    Any ACTIVE member sees this — not admin-only, unlike most of this
    file. Sharing something with "the team" should mean the team can
    actually see it. _get_caller already rejects deactivated callers, so
    reaching this line at all proves current, active membership.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})

    resources = db.list_shared_resources(caller["organization_id"])
    return _response(200, {"resources": resources})


def handle_unshare_resource(event: dict, db: Database, resource_id: str) -> dict:
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can unshare resources"})

    deleted = db.delete_shared_resource(resource_id, caller["organization_id"])
    if not deleted:
        return _response(404, {"error": "resource not found in your organization"})

    db.log_audit_event(
        organization_id=caller["organization_id"], actor_user_id=caller["id"],
        action="resource_unshared", details={"resource_id": resource_id},
    )
    return _response(200, {"unshared": resource_id})


def handle_view_audit_log(event: dict, db: Database) -> dict:
    """
    Issue #265, acceptance criterion #6: "Given an auditor reviews
    administrative activity, when viewing audit logs, then all user,
    role, and permission changes are available with timestamps and actor
    information." Admin-only — this is the same data an auditor would be
    shown, but issue #266 (Invite Auditors) is what will actually grant
    auditors their own restricted access; that role doesn't exist yet.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})
    if caller["role"] != "admin":
        return _response(403, {"error": "only admins can view the audit log"})

    entries = db.get_audit_log(caller["organization_id"])
    return _response(200, {"entries": entries})


def _route_path(event: dict) -> str:
    """
    The path to route on, with the stage prefix removed.

    This API is deployed to a named stage ("default"), not to $default, so
    the invoke URL is .../default/team and API Gateway hands the Lambda a
    rawPath of "/default/team" — even though it matched the route key
    "GET /team" to get here. Comparing rawPath directly against "/team"
    therefore produced a 404 for every single request once the routes were
    registered: reachable, authenticated, and then rejected by our own
    router. Nothing local could show this, because there is no stage in
    front of the local test server or the unit tests.

    Stripping it here rather than registering "/default/..." route keys
    keeps the stage name out of the application: deploy the same code to a
    second stage and it keeps working.
    """
    path = event.get("rawPath", "")
    stage = (event.get("requestContext") or {}).get("stage", "")
    if stage and stage != "$default":
        prefix = f"/{stage}"
        if path == prefix:
            return "/"
        if path.startswith(prefix + "/"):
            return path[len(prefix):]
    return path


# The seven stages of the onboarding wizard, in order. Steps beyond the
# three that are built have no signal yet; they are listed so the wizard and
# this endpoint agree on what the journey is, and so a stage that gets built
# later only needs its check added here.
ONBOARDING_STEPS = [
    "infrastructure", "team", "auditor",
    "workspace", "compliance", "governance", "training",
]


def handle_onboarding_progress(event: dict, db: Database) -> dict:
    """
    Which onboarding steps this organization has completed, decided here
    rather than by the page asking.

    The wizard used to work this out itself from three separate endpoints.
    That is fine for drawing a progress bar, but the moment a step's
    completion is also *recorded*, the caller would be asserting it — and a
    recorded completion that the client claimed is a tick box by another
    name, which is exactly what this design avoids (see the functional
    design, "there is no checkbox anywhere").

    So every signal is read from the database here, and a first completion is
    written as a side effect. Calling this repeatedly is safe: the write does
    nothing once the step is on record.
    """
    caller = _get_caller(event, db)
    if not caller:
        return _response(401, {"error": "unauthorized"})

    org = caller["organization_id"]

    done = {
        # A connected cloud account that has not fallen away. This mirrors
        # what the dashboard endpoint reports, but reads it from the same
        # place the rest of this handler does.
        "infrastructure": len(db.list_organization_cloud_accounts(org)) > 0,
        # Someone besides the admin, or an invitation on its way. The step
        # measures what the admin has to do, not what an invitee still has
        # to decide.
        "team": db.count_organization_members(org) > 1 or db.count_pending_invites(org) > 0,
        "auditor": db.count_organization_engagements(org) > 0,
        # A connected workspace integration on any of this organization's
        # cloud accounts. One is enough: the step asks to connect a
        # workspace, not to connect all of them — the same bar step 1 sets,
        # where AWS completes it while five other providers are still in
        # development.
        "workspace": db.count_organization_integrations(org) > 0,
    }

    for step, is_done in done.items():
        if is_done:
            db.record_step_completion(org, step)

    completions = db.get_step_completions(org)

    # Steps 5 to 7 are evaluated by governance_handler, not here, so this
    # endpoint cannot say whether they are complete *now* — only that they
    # have been. That handler records a completion from its own database
    # read, and a recorded completion is never removed. `available` stays
    # false for those three, so the difference remains visible to a caller.
    evaluated_here = set(done)
    for step in ONBOARDING_STEPS:
        if step not in evaluated_here:
            done[step] = step in completions

    return _response(200, {
        "steps": [
            {
                "step": step,
                "done": done.get(step, False),
                "available": step in evaluated_here,
                "completed_at": completions.get(step),
            }
            for step in ONBOARDING_STEPS
        ],
        "completed_count": sum(1 for s in ONBOARDING_STEPS if done.get(s)),
        "total_count": len(ONBOARDING_STEPS),
    })


def lambda_handler(event, context):
    """
    Routes (payload format v2.0, matching the other Lambdas behind
    hzf92ft6j7 — see api_inventory.md), registered on 6 October 2026 by
    scripts/routes-aanmelden.ps1. Uploading a changed package stays a
    manual step, same as everything else in this repo.

        GET    /onboarding/progress        -> handle_onboarding_progress
        GET    /team                       -> handle_list_team (includes mfa_required)
        GET    /team/audit-log             -> handle_view_audit_log
        GET    /team/cloud-accounts        -> handle_list_organization_cloud_accounts
        GET    /team/shared-resources      -> handle_list_shared_resources
        POST   /team/shared-resources      -> handle_share_resource
        DELETE /team/shared-resources/{id} -> handle_unshare_resource
        POST   /team/invite                -> handle_invite_member
        POST   /team/accept-invite         -> handle_accept_invite
        PATCH  /team/member/{id}           -> handle_update_role
        PATCH  /team/mfa-policy            -> handle_update_mfa_policy
        DELETE /team/invite/{id}           -> handle_revoke_invite
        DELETE /team/member/{id}           -> handle_deactivate_member
    """
    method = event.get("requestContext", {}).get("http", {}).get("method", "")
    path   = _route_path(event)
    params = event.get("pathParameters") or {}

    db = None
    try:
        db = Database()

        if method == "GET" and path.rstrip("/") == "/onboarding/progress":
            return handle_onboarding_progress(event, db)
        if method == "GET" and path.rstrip("/") == "/team":
            return handle_list_team(event, db)
        if method == "GET" and path.rstrip("/") == "/team/audit-log":
            return handle_view_audit_log(event, db)
        if method == "GET" and path.rstrip("/") == "/team/cloud-accounts":
            return handle_list_organization_cloud_accounts(event, db)
        if method == "GET" and path.rstrip("/") == "/team/shared-resources":
            return handle_list_shared_resources(event, db)
        if method == "POST" and path.rstrip("/") == "/team/shared-resources":
            return handle_share_resource(event, db)
        if method == "DELETE" and path.startswith("/team/shared-resources/"):
            return handle_unshare_resource(event, db, params.get("id", ""))
        if method == "POST" and path.rstrip("/") == "/team/invite":
            return handle_invite_member(event, db)
        if method == "POST" and path.rstrip("/") == "/team/accept-invite":
            return handle_accept_invite(event, db)
        if method == "DELETE" and path.startswith("/team/invite/"):
            return handle_revoke_invite(event, db, params.get("id", ""))
        if method == "PATCH" and path.rstrip("/") == "/team/mfa-policy":
            return handle_update_mfa_policy(event, db)
        if method == "PATCH" and path.startswith("/team/member/"):
            return handle_update_role(event, db, params.get("id", ""))
        if method == "DELETE" and path.startswith("/team/member/"):
            return handle_deactivate_member(event, db, params.get("id", ""))

        return _response(404, {"error": f"no route for {method} {path}"})

    except Exception as e:
        # Full detail goes to the logs only — returning str(e) to the
        # caller risks leaking internal details (e.g. database error
        # messages can include column/constraint names).
        logger.error(f"team_handler: unhandled error — {e}", exc_info=True)
        return _response(500, {"error": "internal server error"})
    finally:
        if db:
            db.close()
