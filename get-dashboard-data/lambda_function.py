import json
from datetime import datetime, timezone

import boto3
import psycopg2

CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
}

# Real scan cadence: EventBridge rule "cspm-weekly-orchestrator" runs
# cron(0 18 ? * MON *) — every Monday. 10 days gives room for one run to
# land a bit late before data is flagged stale, without waiting almost a
# full extra week (this is the same "actualiteit" concept the Trust
# Center's per-framework last_verified and the Questionnaire Automation
# answer-staleness check already use, generalized here to the main
# dashboard and every framework page that reads this same API).
STALE_THRESHOLD_DAYS = 10


# Mapped-compliance-framework names (findings.framework values written by
# the framework mapper Lambdas). The Issues list already excludes these by
# default so the same real misconfiguration doesn't show up as 20+ near-
# duplicate "Fix" cards, one per framework that happens to also flag it
# (see FRAMEWORK_SERVICES in niagaros-dashboard.html). The severity-
# breakdown cards (section 4 below) summed every framework's own copy of
# the same finding instead, so "High Severity: 197" and the Issues list's
# actual 6 real HIGH/FAIL issues silently disagreed. Excluding the same
# framework names here keeps both counts consistent.
MAPPED_FRAMEWORK_NAMES = (
    'ISO 27001:2022', 'NIST CSF v2.0', 'GDPR', 'SOC2', 'PCI DSS v4.0', 'NIS2', 'HIPAA',
    'NIST 800-53 Rev 5', 'BSI-C5', 'CSA CCM 4.0', 'FedRAMP Moderate Rev 4', 'ISO 42001',
    'ISO 27017', 'AWS FTR', 'MVSP', 'TISAX', 'HITRUST CSF', 'DORA', 'CRI Profile',
    'EU AI Act', 'NIST AI RMF', 'ISO 27701', 'ISO 27018', 'Microsoft SSPA',
    'CIS Controls v8.1', '23 NYCRR 500 (NYDFS)', 'NIST Privacy Framework',
)


# Section 5 of the dashboard response: every finding of one cloud account, with the service a framework page
# filters on. Split around the WHERE clause so the auditor view can add its framework filter (issue #266).
FINDINGS_SELECT = """
                    SELECT
                        f.check_id,
                        CASE
                            -- Mapped-framework findings resolve to their own framework
                            -- first (see the identical fix in the per-service query above).
                            WHEN f.framework = 'ISO 27001:2022' THEN 'ISO27001'
                            WHEN f.framework = 'NIST CSF v2.0'  THEN 'NIST'
                            WHEN f.framework = 'GDPR'            THEN 'GDPR'
                            WHEN f.framework = 'SOC2'            THEN 'SOC2'
                            WHEN f.framework = 'PCI DSS v4.0'   THEN 'PCIDSS'
                            WHEN f.framework = 'NIS2'            THEN 'NIS2'
                            WHEN f.framework = 'HIPAA'           THEN 'HIPAA'
                            WHEN f.framework = 'NIST 800-53 Rev 5' THEN 'NIST80053'
                            WHEN f.framework = 'BSI-C5'          THEN 'BSIC5'
                            WHEN f.framework = 'CSA CCM 4.0'     THEN 'CSACCM'
                            WHEN f.framework = 'FedRAMP Moderate Rev 4' THEN 'FEDRAMP'
                            WHEN f.framework = 'ISO 42001'       THEN 'ISO42001'
                            WHEN f.framework = 'ISO 27017'       THEN 'ISO27017'
                            WHEN f.framework = 'AWS FTR'         THEN 'AWSFTR'
                            WHEN f.framework = 'MVSP'            THEN 'MVSP'
                            WHEN f.framework = 'TISAX'           THEN 'TISAX'
                            WHEN f.framework = 'HITRUST CSF'     THEN 'HITRUST'
                            WHEN f.framework = 'DORA'            THEN 'DORA'
                            WHEN f.framework = 'CRI Profile'     THEN 'CRIPROFILE'
                            WHEN f.framework = 'EU AI Act'       THEN 'EUAIACT'
                            WHEN f.framework = 'NIST AI RMF'     THEN 'NISTAIRMF'
                            WHEN f.framework = 'ISO 27701'       THEN 'ISO27701'
                            WHEN f.framework = 'ISO 27018'       THEN 'ISO27018'
                            WHEN f.framework = 'Microsoft SSPA'  THEN 'SSPA'
                            WHEN f.framework = 'CIS Controls v8.1' THEN 'CISCTRL'
                            WHEN f.framework = '23 NYCRR 500 (NYDFS)' THEN 'NYDFS'
                            WHEN f.framework = 'NIST Privacy Framework' THEN 'NISTPRIV'
                            WHEN f.check_id LIKE 'CloudWatch%%' THEN 'CloudWatch'
                            WHEN r.resource_type IN ('cloudwatch_trail','cloudwatch_account') THEN 'CloudWatch'
                            WHEN f.check_id LIKE 'IAM%%'        THEN 'IAM'
                            WHEN f.check_id LIKE 'S3%%'         THEN 'S3'
                            WHEN f.check_id LIKE 'RDS%%'        THEN 'RDS'
                            WHEN f.check_id LIKE 'DynamoDB%%'   THEN 'RDS'
                            WHEN f.check_id LIKE 'KMS%%'        THEN 'KMS'
                            WHEN f.check_id LIKE 'Cognito%%'    THEN 'Cognito'
                            WHEN f.check_id LIKE 'github%%'     THEN 'GitHub'
                            WHEN r.resource_type IN ('github_repository','github_organization') THEN 'GitHub'
                            ELSE r.resource_type
                        END AS service,
                        UPPER(f.severity) AS severity,
                        f.result,
                        f.title,
                        f.description,
                        f.remediation,
                        r.resource_name,
                        r.resource_id,
                        f.framework,
                        f.details
                    FROM findings f
                    JOIN resources r ON f.resource_id = r.id
                    WHERE r.cloud_account_id = %s
"""
FINDINGS_ORDER = """
                    ORDER BY
                        CASE UPPER(f.severity)
                            WHEN 'CRITICAL' THEN 1
                            WHEN 'HIGH'     THEN 2
                            WHEN 'MEDIUM'   THEN 3
                            WHEN 'LOW'      THEN 4
                            ELSE 5
                        END,
                        f.check_id
"""


def _finding_row(row):
    return {
        "check_id":      row[0],
        "service":       row[1],
        "severity":      row[2],
        "result":        row[3],
        "title":         row[4] or row[0],
        "description":   row[5] or "",
        "remediation":   row[6] or "",
        "resource_name": row[7] or "",
        "resource_id":   row[8] or "",
        "framework":     row[9] or "",
        "details":       row[10] or "",
    }


# Issue #266, framework-specific audits. Framework page key -> the findings.framework values that page shows (upper
# case, the same comparison each page makes in its own filter). Keys match AUDIT_FRAMEWORKS in api/auditor_handler.py
# and FRAMEWORK_GROUPS in frontend/public/nav.js; tests/unit/test_auditor_frameworks.py keeps the three in step.
# ISO 42001 has no mapped findings yet (its page lists the controls); it still opens, with an empty list.
AUDITOR_FRAMEWORKS = {
    "iso27001":     ("ISO 27001:2022",),
    "nist_csf":     ("NIST CSF V2.0",),
    "nist_800_53":  ("NIST 800-53 REV 5",),
    "cis_controls": ("CIS CONTROLS V8.1",),
    "cis_benchmark": ("CIS AWS FOUNDATIONS BENCHMARK V5.0.0", "AWS FOUNDATIONAL SECURITY BEST PRACTICES"),
    "soc2":         ("SOC2",),
    "csa_ccm":      ("CSA CCM 4.0",),
    "c5":           ("BSI-C5",),
    "gdpr":         ("GDPR",),
    "iso27701":     ("ISO 27701",),
    "iso27018":     ("ISO 27018",),
    "nist_privacy": ("NIST PRIVACY FRAMEWORK",),
    "sspa":         ("MICROSOFT SSPA",),
    "iso42001":     ("ISO 42001",),
    "eu_ai_act":    ("EU AI ACT",),
    "nist_ai_rmf":  ("NIST AI RMF",),
    "iso27017":     ("ISO 27017",),
    "aws_ftr":      ("AWS FTR",),
    "mvsp":         ("MVSP",),
    "fedramp":      ("FEDRAMP MODERATE REV 4",),
    "nis2":         ("NIS2",),
    "dora":         ("DORA",),
    "tisax":        ("TISAX",),
    "hipaa":        ("HIPAA",),
    "hitrust":      ("HITRUST CSF",),
    "pci_dss":      ("PCI DSS V4.0",),
    "cri_profile":  ("CRI PROFILE",),
    "nydfs":        ("23 NYCRR 500 (NYDFS)",),
}

AUDITOR_DENIED = "This page is not part of your audit. Choose the frameworks you audit in the auditor portal."


AUDITOR_DASHBOARD = "dashboard"


def _auditor_counts(findings):
    """Dashboard numbers for an auditor, counted only from the findings they may see: per-service cards (each
    framework's own rows, like section 3 of the member dashboard), the headline total and the severity split. A
    member's headline leaves out mapped-framework copies; an auditor's chosen frameworks are often only mapped ones,
    so their numbers count every row in their audit instead of borrowing the whole account's."""
    services, sev = {}, {}
    for f in findings:
        for bucket, key in ((services, f["service"] or "Other"), (sev, (f["severity"] or "").upper())):
            c = bucket.setdefault(key, [0, 0])
            c[0] += 1
            c[1] += f["result"] == "PASS"
    total = len(findings)
    passed = sum(1 for f in findings if f["result"] == "PASS")
    return {
        "services": [{"service": k, "total": t, "passed": p, "failed": t - p, "score": round(p * 100.0 / t, 1),
                      "last_verified": None, "is_stale": False} for k, (t, p) in sorted(services.items())],
        "total": {"service": "TOTAL", "total": total, "passed": passed, "failed": total - passed,
                  "score": round(passed * 100.0 / total, 1) if total else 0, "last_verified": None, "is_stale": False},
        "by_severity": {k: {"total": t, "passed": p, "failed": t - p} for k, (t, p) in sev.items()},
    }


def _auditor_view(conn, email, account_id, framework_key):
    """(status, body) for an external auditor opening one framework page, or the dashboard (framework_key "dashboard":
    every framework they chose at once), read-only.

    Allowed only when, at this moment: the caller is on an engagement that has not ended or been closed, the account
    is in that engagement's scope, and the auditor chose this framework. The answer holds the scope accounts, the
    account's scan metadata and the findings of this one framework, nothing else (no other frameworks, no backup or
    restore-test data, no heatmap). Every opened page is written to the engagement's activity log."""
    if framework_key != AUDITOR_DASHBOARD and framework_key not in AUDITOR_FRAMEWORKS:
        return 403, {"error": AUDITOR_DENIED, "code": "auditor_framework_unknown"}
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT ae.id, ae.name, ae.end_date
                FROM engagement_auditors ea
                JOIN audit_engagements ae ON ae.id = ea.engagement_id
                WHERE lower(ea.email) = lower(%s)
                  AND ae.end_date >= CURRENT_DATE
                  AND ae.closed_at IS NULL
                ORDER BY ae.end_date ASC
                LIMIT 1
            """, (email,))
            eng = cur.fetchone()
            if not eng:
                return 403, {"error": "Access denied"}
            engagement_id = str(eng[0])

            cur.execute("""
                SELECT ca.id, ca.account_name, ca.account_id, ca.last_scan_at, ca.status
                FROM engagement_scope es
                JOIN cloud_accounts ca ON ca.id = es.cloud_account_id
                WHERE es.engagement_id = %s
                ORDER BY ca.account_name
            """, (engagement_id,))
            scope = cur.fetchall()
            scope_ids = [str(r[0]) for r in scope]
            if not account_id and scope_ids:
                account_id = scope_ids[0]
            if not account_id or str(account_id) not in scope_ids:
                return 403, {"error": "This cloud account is not in your audit scope.", "code": "auditor_scope"}

            cur.execute("""
                SELECT framework_key FROM engagement_frameworks
                WHERE engagement_id = %s ORDER BY framework_key
            """, (engagement_id,))
            chosen = [r[0] for r in cur.fetchall()]
            # The dashboard is the auditor's overview of every framework they chose (none chosen: nothing to show yet,
            # back to the portal to choose); a framework page needs that one framework to be chosen.
            shown = [k for k in chosen if k in AUDITOR_FRAMEWORKS] if framework_key == AUDITOR_DASHBOARD else \
                ([framework_key] if framework_key in chosen else [])
            if not shown:
                return 403, {"error": AUDITOR_DENIED, "code": "auditor_framework_not_selected"}
            names = sorted({n for k in shown for n in AUDITOR_FRAMEWORKS[k]})

            cur.execute(FINDINGS_SELECT + "                      AND UPPER(f.framework) = ANY(%s)\n" + FINDINGS_ORDER,
                        (account_id, names))
            findings = [_finding_row(row) for row in cur.fetchall()]

            cur.execute("""
                INSERT INTO engagement_activity_log (engagement_id, auditor_email, action, details)
                VALUES (%s, %s, 'framework_viewed', %s)
            """, (engagement_id, email.lower(), json.dumps({"framework": framework_key, "cloud_account_id": account_id})))
        conn.commit()
    except Exception as e:
        print(f"[get-dashboard-data] auditor view failed: {type(e).__name__}")
        try:
            conn.rollback()
        except Exception:
            pass
        return 503, {"error": "Could not load the audit view, please retry"}

    row = next(r for r in scope if str(r[0]) == str(account_id))
    last_scan_at = row[3]
    if last_scan_at and last_scan_at.tzinfo is None:
        last_scan_at = last_scan_at.replace(tzinfo=timezone.utc)
    return 200, {
        "accounts": [
            {"id": str(r[0]), "name": r[1] or str(r[0])[:8], "aws_account_id": r[2] or "",
             "last_scan_at": str(r[3]) if r[3] else None, "status": r[4] or "active"}
            for r in scope
        ],
        "account_name": row[1] or str(row[0])[:8],
        "aws_account_id": row[2] or "",
        "last_scan_at": str(row[3]) if row[3] else "Unknown",
        "is_stale": _is_stale(last_scan_at),
        "stale_threshold_days": STALE_THRESHOLD_DAYS,
        "status": row[4] or "active",
        **_auditor_counts(findings),
        "findings": findings,
        "dr_test_results": [],
        "auditor": {
            "engagement": eng[1],
            "access_ends": str(eng[2]),
            "framework": framework_key,
            "frameworks": chosen,
            "read_only": True,
        },
    }


def _is_stale(last_scan_at):
    if not last_scan_at:
        return None  # never scanned — not "stale", just unknown
    age_days = (datetime.now(timezone.utc) - last_scan_at).total_seconds() / 86400
    return age_days > STALE_THRESHOLD_DAYS


def get_db_connection():
    client = boto3.client("secretsmanager", region_name="eu-west-1")
    secret = json.loads(
        client.get_secret_value(SecretId="cspm/database/credentials")["SecretString"]
    )
    return psycopg2.connect(
        host=secret["host"],
        port=secret.get("port", 5432),
        dbname=secret["database"],
        user=secret["username"],
        password=secret["password"],
        sslmode="require",
        connect_timeout=10,
    )


def get_authenticated_email(event):
    """Validate Cognito access token from Authorization header. Returns email or None."""
    headers = event.get("headers") or {}
    auth = headers.get("Authorization") or headers.get("authorization") or ""
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if not token:
        return None
    try:
        cognito = boto3.client("cognito-idp", region_name="eu-west-1")
        resp = cognito.get_user(AccessToken=token)
        for attr in resp["UserAttributes"]:
            if attr["Name"] == "email":
                return attr["Value"]
    except Exception:
        return None
    return None


def lambda_handler(event, context):
    if event.get("httpMethod") == "OPTIONS":
        return {"statusCode": 200, "headers": CORS, "body": ""}

    # Validate token — all requests must be authenticated
    authenticated_email = get_authenticated_email(event)
    if not authenticated_email:
        return {
            "statusCode": 401,
            "headers": {**CORS, "Content-Type": "application/json"},
            "body": json.dumps({"error": "Unauthorized"}),
        }

    qs = event.get("queryStringParameters") or {}

    # Email lookup (React app checks if user needs onboarding)
    if qs.get("email"):
        if qs["email"] != authenticated_email:
            return {
                "statusCode": 403,
                "headers": {**CORS, "Content-Type": "application/json"},
                "body": json.dumps({"error": "Forbidden"}),
            }
        try:
            conn_check = get_db_connection()
            with conn_check.cursor() as cur:
                cur.execute(
                    "SELECT id FROM cloud_accounts WHERE owner_email = %s LIMIT 1",
                    (authenticated_email,),
                )
                row = cur.fetchone()
            conn_check.close()
            if not row:
                return {
                    "statusCode": 200,
                    "headers": {**CORS, "Content-Type": "application/json"},
                    "body": json.dumps({"needs_onboarding": True}),
                }
            account_id = str(row[0])
        except Exception as e:
            return {
                "statusCode": 200,
                "headers": {**CORS, "Content-Type": "application/json"},
                "body": json.dumps({"needs_onboarding": True, "_debug": str(e)}),
            }
    else:
        account_id = qs.get("account_id") or None

    data = {
        "accounts": [],
        "last_scan_at": "Unknown",
        "account_name": account_id[:8] if account_id else "",
        "aws_account_id": "",
        "status": "active",
        "total": None,
        "services": [],
        "by_severity": {},
        "findings": [],
        "dr_test_results": [],
        "_debug": {},
    }

    try:
        conn = get_db_connection()
    except Exception as e:
        data["_debug"]["connection"] = str(e)
        return {
            "statusCode": 500,
            "headers": {**CORS, "Content-Type": "application/json"},
            "body": json.dumps(data),
        }

    try:
        with conn.cursor() as cur:

            # ── 1. Accounts — only accounts owned by this user ───────
            try:
                cur.execute("""
                    SELECT c.id, c.account_name, c.account_id, c.last_scan_at, c.status
                    FROM cloud_accounts c
                    WHERE lower(c.owner_email) = lower(%(e)s)
                       OR EXISTS (
                            SELECT 1 FROM bu_accounts ba
                            JOIN business_units b ON b.id = ba.business_unit_id
                            JOIN organizations o ON o.id = b.organization_id
                            LEFT JOIN org_members m ON m.organization_id = o.id AND lower(m.email) = lower(%(e)s)
                            WHERE ba.cloud_account_id = c.id
                              AND ( lower(o.owner_email) = lower(%(e)s)
                                    OR (m.id IS NOT NULL AND (m.business_unit_id IS NULL OR m.business_unit_id = b.id)) ) )
                    ORDER BY c.account_name
                """, {"e": authenticated_email})
                for row in cur.fetchall():
                    data["accounts"].append({
                        "id":             str(row[0]),
                        "name":           row[1] or str(row[0])[:8],
                        "aws_account_id": row[2] or "",
                        "last_scan_at":   str(row[3]) if row[3] else None,
                        "status":         row[4] or "active",
                    })
            except Exception as e:
                data["_debug"]["accounts"] = str(e)
                conn.rollback()

            # ── Auditor view (issue #266) ────────────────────────────
            # An external auditor is not a member of the audited organization, so the member checks above give them
            # nothing. A framework page opened in auditor mode sends auditor_framework=<page key>; only then, and only
            # when the caller has no member access to the requested account, the engagement decides what they see.
            auditor_fw = (qs.get("auditor_framework") or "").strip().lower()
            member_ids = {a["id"] for a in data["accounts"]}
            if auditor_fw and ((account_id not in member_ids) if account_id else not member_ids):
                status, body = _auditor_view(conn, authenticated_email, account_id, auditor_fw)
                conn.close()
                return {
                    "statusCode": status,
                    "headers": {**CORS, "Content-Type": "application/json", "Cache-Control": "no-store"},
                    "body": json.dumps(body, default=str),
                }

            # Fall back to first owned account if none specified
            if not account_id and data["accounts"]:
                account_id = data["accounts"][0]["id"]

            if not account_id:
                conn.close()
                return {
                    "statusCode": 200,
                    "headers": {**CORS, "Content-Type": "application/json"},
                    "body": json.dumps({"needs_onboarding": True}),
                }

            # ── Ownership check ──────────────────────────────────────
            try:
                cur.execute("""
                    SELECT c.id FROM cloud_accounts c
                    WHERE c.id = %(id)s
                      AND ( lower(c.owner_email) = lower(%(e)s)
                            OR EXISTS (
                                SELECT 1 FROM bu_accounts ba
                                JOIN business_units b ON b.id = ba.business_unit_id
                                JOIN organizations o ON o.id = b.organization_id
                                LEFT JOIN org_members m ON m.organization_id = o.id AND lower(m.email) = lower(%(e)s)
                                WHERE ba.cloud_account_id = c.id
                                  AND ( lower(o.owner_email) = lower(%(e)s)
                                        OR (m.id IS NOT NULL AND (m.business_unit_id IS NULL OR m.business_unit_id = b.id)) ) ) )
                """, {"id": account_id, "e": authenticated_email})
                if not cur.fetchone():
                    conn.close()
                    return {
                        "statusCode": 403,
                        "headers": {**CORS, "Content-Type": "application/json"},
                        "body": json.dumps({"error": "Access denied"}),
                    }
            except Exception as e:
                # Fail closed: if ownership cannot be verified, no account data is returned.
                print(f"[get-dashboard-data] ownership check failed: {e}")
                conn.close()
                return {
                    "statusCode": 503,
                    "headers": {**CORS, "Content-Type": "application/json"},
                    "body": json.dumps({"error": "Could not verify account access, please retry"}),
                }

            # ── 2. Current account metadata ─────────────────────────
            try:
                cur.execute("""
                    SELECT last_scan_at, account_name, account_id, status
                    FROM cloud_accounts
                    WHERE id = %s
                """, (account_id,))
                row = cur.fetchone()
                if row:
                    last_scan_at = row[0]
                    if last_scan_at and last_scan_at.tzinfo is None:
                        last_scan_at = last_scan_at.replace(tzinfo=timezone.utc)
                    data["last_scan_at"]         = str(row[0]) if row[0] else "Unknown"
                    data["account_name"]         = row[1] if row[1] else account_id[:8]
                    data["aws_account_id"]       = row[2] if row[2] else ""
                    data["is_stale"]             = _is_stale(last_scan_at)
                    data["stale_threshold_days"] = STALE_THRESHOLD_DAYS
                    # Kept from #269: the onboarding wizard decides whether step 1
                    # counts as done by looking at this field, so dropping it would
                    # silently mark every connected account as not yet onboarded.
                    data["status"]               = row[3] or "active"
            except Exception as e:
                data["_debug"]["meta"] = str(e)
                conn.rollback()

            # ── 3. Per-service stats ─────────────────────────────────
            try:
                cur.execute("""
                    SELECT
                        COALESCE(service, 'TOTAL') AS service,
                        COUNT(*) AS total,
                        COUNT(*) FILTER (WHERE result = 'PASS') AS passed,
                        COUNT(*) FILTER (WHERE result = 'FAIL') AS failed,
                        ROUND(COUNT(*) FILTER (WHERE result = 'PASS') * 100.0 / COUNT(*), 1) AS score,
                        MAX(detected_at) AS last_verified
                    FROM (
                        SELECT
                            CASE
                                -- Mapped-framework findings must resolve to their own
                                -- framework FIRST — otherwise any framework's CloudWatch/
                                -- IAM/S3/etc-based control gets swallowed into the generic
                                -- raw-scan bucket below just because of its resource_type
                                -- or check_id prefix.
                                WHEN f.framework = 'ISO 27001:2022' THEN 'ISO27001'
                                WHEN f.framework = 'NIST CSF v2.0'  THEN 'NIST'
                                WHEN f.framework = 'GDPR'            THEN 'GDPR'
                                WHEN f.framework = 'SOC2'            THEN 'SOC2'
                                WHEN f.framework = 'PCI DSS v4.0'   THEN 'PCIDSS'
                                WHEN f.framework = 'NIS2'            THEN 'NIS2'
                                WHEN f.framework = 'HIPAA'           THEN 'HIPAA'
                                WHEN f.framework = 'NIST 800-53 Rev 5' THEN 'NIST80053'
                                WHEN f.framework = 'BSI-C5'          THEN 'BSIC5'
                                WHEN f.framework = 'CSA CCM 4.0'     THEN 'CSACCM'
                                WHEN f.framework = 'FedRAMP Moderate Rev 4' THEN 'FEDRAMP'
                                WHEN f.framework = 'ISO 42001'       THEN 'ISO42001'
                                WHEN f.framework = 'ISO 27017'       THEN 'ISO27017'
                                WHEN f.framework = 'AWS FTR'         THEN 'AWSFTR'
                                WHEN f.framework = 'MVSP'            THEN 'MVSP'
                                WHEN f.framework = 'TISAX'           THEN 'TISAX'
                                WHEN f.framework = 'HITRUST CSF'     THEN 'HITRUST'
                                WHEN f.framework = 'DORA'            THEN 'DORA'
                                WHEN f.framework = 'CRI Profile'     THEN 'CRIPROFILE'
                                WHEN f.framework = 'EU AI Act'       THEN 'EUAIACT'
                                WHEN f.framework = 'NIST AI RMF'     THEN 'NISTAIRMF'
                                WHEN f.framework = 'ISO 27701'       THEN 'ISO27701'
                                WHEN f.framework = 'ISO 27018'       THEN 'ISO27018'
                                WHEN f.framework = 'Microsoft SSPA'  THEN 'SSPA'
                            WHEN f.framework = 'CIS Controls v8.1' THEN 'CISCTRL'
                            WHEN f.framework = '23 NYCRR 500 (NYDFS)' THEN 'NYDFS'
                            WHEN f.framework = 'NIST Privacy Framework' THEN 'NISTPRIV'
                                -- Raw CIS/FSBP scan findings (no mapped framework above)
                                -- fall back to service inferred from check_id/resource_type.
                                WHEN f.check_id LIKE 'CloudWatch%%' THEN 'CloudWatch'
                                WHEN r.resource_type IN ('cloudwatch_trail','cloudwatch_account') THEN 'CloudWatch'
                                WHEN f.check_id LIKE 'IAM%%'        THEN 'IAM'
                                WHEN f.check_id LIKE 'S3%%'         THEN 'S3'
                                WHEN f.check_id LIKE 'RDS%%'        THEN 'RDS'
                                WHEN f.check_id LIKE 'DynamoDB%%'   THEN 'RDS'
                                WHEN f.check_id LIKE 'KMS%%'        THEN 'KMS'
                                WHEN f.check_id LIKE 'Cognito%%'    THEN 'Cognito'
                                WHEN f.check_id LIKE 'github%%'     THEN 'GitHub'
                                WHEN r.resource_type IN ('github_repository','github_organization') THEN 'GitHub'
                                ELSE 'Other'
                            END AS service,
                            f.result,
                            f.detected_at
                        FROM findings f
                        JOIN resources r ON f.resource_id = r.id
                        WHERE r.cloud_account_id = %s
                    ) sub
                    GROUP BY ROLLUP(service)
                    ORDER BY CASE COALESCE(service, 'TOTAL')
                        WHEN 'TOTAL'      THEN 0
                        WHEN 'CloudWatch' THEN 1
                        WHEN 'S3'         THEN 2
                        WHEN 'IAM'        THEN 3
                        WHEN 'RDS'        THEN 4
                        WHEN 'KMS'        THEN 5
                        WHEN 'Cognito'    THEN 6
                        WHEN 'GitHub'     THEN 7
                        WHEN 'ISO27001'   THEN 8
                        WHEN 'NIST'       THEN 9
                        WHEN 'GDPR'       THEN 10
                        WHEN 'SOC2'       THEN 11
                        WHEN 'PCIDSS'     THEN 12
                        WHEN 'NIS2'       THEN 13
                        WHEN 'HIPAA'      THEN 14
                        WHEN 'NIST80053'  THEN 15
                        WHEN 'BSIC5'      THEN 16
                        WHEN 'CSACCM'     THEN 17
                        WHEN 'FEDRAMP'    THEN 18
                        WHEN 'ISO42001'   THEN 19
                        WHEN 'ISO27017'   THEN 20
                        WHEN 'AWSFTR'     THEN 21
                        WHEN 'MVSP'       THEN 22
                        WHEN 'TISAX'      THEN 23
                        WHEN 'HITRUST'    THEN 24
                        WHEN 'DORA'       THEN 25
                        WHEN 'CRIPROFILE' THEN 26
                        WHEN 'EUAIACT'    THEN 27
                        WHEN 'NISTAIRMF'  THEN 28
                        WHEN 'ISO27701'   THEN 29
                        WHEN 'ISO27018'   THEN 30
                        WHEN 'SSPA'       THEN 31
                        ELSE 32
                    END
                """, (account_id,))
                for row in cur.fetchall():
                    last_verified = row[5]
                    if last_verified and last_verified.tzinfo is None:
                        last_verified = last_verified.replace(tzinfo=timezone.utc)
                    entry = {
                        "service":      row[0],
                        "total":        row[1],
                        "passed":       row[2],
                        "failed":       row[3],
                        "score":        float(row[4]),
                        "last_verified": row[5].isoformat() if row[5] else None,
                        "is_stale":     _is_stale(last_verified),
                    }
                    if row[0] == "TOTAL":
                        pass  # replaced below by the deduplicated headline total
                    else:
                        data["services"].append(entry)
            except Exception as e:
                data["_debug"]["services"] = str(e)
                conn.rollback()

            # ── 3b. Headline score — deduplicated, like Wiz/Vanta/AWS Security
            # Hub show it: one real misconfiguration counted once, not once per
            # compliance framework that also happens to cite it. The per-
            # framework cards above (data["services"]) intentionally keep
            # every framework's own citation — that's the correct, standard
            # way to show "NIST 800-53: 94%" next to "PCI DSS: 95%" separately.
            # The headline "X of Y checks passing" gauge is a different number
            # with a different job (overall real posture), so it uses the same
            # raw-only scope as the severity cards and Issues list instead of
            # summing every framework's duplicate copy of the same finding.
            try:
                cur.execute("""
                    SELECT COUNT(*), COUNT(*) FILTER (WHERE f.result = 'PASS'), MAX(f.detected_at)
                    FROM findings f
                    JOIN resources r ON f.resource_id = r.id
                    WHERE r.cloud_account_id = %s
                      AND (f.framework IS NULL OR f.framework NOT IN %s)
                """, (account_id, MAPPED_FRAMEWORK_NAMES))
                total, passed, last_verified = cur.fetchone()
                total = total or 0
                passed = passed or 0
                if last_verified and last_verified.tzinfo is None:
                    last_verified = last_verified.replace(tzinfo=timezone.utc)
                data["total"] = {
                    "service":       "TOTAL",
                    "total":         total,
                    "passed":        passed,
                    "failed":        total - passed,
                    "score":         round(passed * 100.0 / total, 1) if total else 0,
                    "last_verified": last_verified.isoformat() if last_verified else None,
                    "is_stale":      _is_stale(last_verified),
                }
            except Exception as e:
                data["_debug"]["total"] = str(e)
                conn.rollback()

            # ── 4. Severity breakdown ────────────────────────────────
            try:
                cur.execute("""
                    SELECT UPPER(f.severity),
                        COUNT(*),
                        COUNT(*) FILTER (WHERE f.result = 'PASS'),
                        COUNT(*) FILTER (WHERE f.result = 'FAIL')
                    FROM findings f
                    JOIN resources r ON f.resource_id = r.id
                    WHERE r.cloud_account_id = %s
                      AND (f.framework IS NULL OR f.framework NOT IN %s)
                    GROUP BY UPPER(f.severity)
                """, (account_id, MAPPED_FRAMEWORK_NAMES))
                data["by_severity"] = {
                    row[0]: {"total": row[1], "passed": row[2], "failed": row[3]}
                    for row in cur.fetchall()
                }
            except Exception as e:
                data["_debug"]["severity"] = str(e)
                conn.rollback()

            # ── 5. All findings ──────────────────────────────────────
            try:
                cur.execute(FINDINGS_SELECT + FINDINGS_ORDER, (account_id,))
                data["findings"] = [_finding_row(row) for row in cur.fetchall()]
            except Exception as e:
                data["_debug"]["findings"] = str(e)
                conn.rollback()

            # ── 6. Cross-compliance heatmap ──────────────────────────
            try:
                COMPLIANCE_FWS = [
                    ("ISO 27001:2022",     "ISO27001",  "ISO 27001:2022"),
                    ("NIST CSF v2.0",      "NIST",      "NIST CSF v2.0"),
                    ("GDPR",               "GDPR",      "GDPR"),
                    ("SOC2",               "SOC2",      "SOC 2"),
                    ("PCI DSS v4.0",       "PCIDSS",    "PCI DSS v4.0"),
                    ("NIS2",               "NIS2",      "NIS2"),
                    ("HIPAA",              "HIPAA",     "HIPAA"),
                    ("NIST 800-53 Rev 5",  "NIST80053", "NIST SP 800-53"),
                    ("BSI-C5",             "BSIC5",     "BSI C5"),
                    ("CSA CCM 4.0",        "CSACCM",    "CSA CCM 4.0"),
                    ("FedRAMP Moderate Rev 4", "FEDRAMP", "FedRAMP Moderate"),
                    ("ISO 42001",          "ISO42001",  "ISO 42001:2023"),
                    ("ISO 27017",          "ISO27017",  "ISO 27017:2015"),
                    ("AWS FTR",            "AWSFTR",    "AWS Foundational Technical Review"),
                    ("MVSP",               "MVSP",      "Minimum Viable Secure Product"),
                    ("TISAX",              "TISAX",     "TISAX (VDA ISA)"),
                    ("HITRUST CSF",        "HITRUST",   "HITRUST CSF"),
                    ("DORA",               "DORA",      "DORA"),
                    ("CRI Profile",        "CRIPROFILE","CRI Profile"),
                    ("EU AI Act",          "EUAIACT",   "EU AI Act"),
                    ("NIST AI RMF",        "NISTAIRMF", "NIST AI RMF"),
                    ("ISO 27701",          "ISO27701",  "ISO 27701"),
                    ("ISO 27018",          "ISO27018",  "ISO 27018"),
                    ("Microsoft SSPA",     "SSPA",      "Microsoft SSPA"),
                ]
                fw_name_to_id    = {fw[0]: fw[1] for fw in COMPLIANCE_FWS}
                fw_id_to_label   = {fw[1]: fw[2] for fw in COMPLIANCE_FWS}
                fw_names_tuple   = tuple(fw[0] for fw in COMPLIANCE_FWS)

                cur.execute("""
                    SELECT
                        CASE
                            WHEN r.resource_type LIKE 'iam%%'       OR r.resource_type LIKE 'cognito%%'
                                THEN 'Access & Identity'
                            WHEN r.resource_type LIKE 'kms%%'
                                THEN 'Cryptography & Keys'
                            WHEN r.resource_type LIKE 'cloudwatch%%'
                                THEN 'Logging & Monitoring'
                            WHEN r.resource_type LIKE 's3%%'
                                THEN 'Data & Storage'
                            ELSE 'Other Controls'
                        END                                         AS domain,
                        f.framework                                  AS fw_name,
                        COUNT(*)                                     AS total,
                        COUNT(*) FILTER (WHERE f.result = 'PASS')   AS passed
                    FROM findings f
                    JOIN resources r ON f.resource_id = r.id
                    WHERE r.cloud_account_id = %s
                      AND f.framework IN %s
                    GROUP BY 1, 2
                """, (account_id, fw_names_tuple))

                domain_data = {}
                for domain, fw_name, total, passed in cur.fetchall():
                    fw_id = fw_name_to_id.get(fw_name)
                    if not fw_id:
                        continue
                    if domain not in domain_data:
                        domain_data[domain] = {}
                    domain_data[domain][fw_id] = {"total": int(total), "passed": int(passed)}

                active_fws = [
                    {"id": fw[1], "label": fw[2]}
                    for fw in COMPLIANCE_FWS
                    if any(fw[1] in d for d in domain_data.values())
                ]

                DOMAIN_ORDER = [
                    "Access & Identity",
                    "Cryptography & Keys",
                    "Logging & Monitoring",
                    "Data & Storage",
                    "Other Controls",
                ]
                domains_out = []
                for domain in DOMAIN_ORDER:
                    if domain not in domain_data:
                        continue
                    scores = []
                    for fw in active_fws:
                        d = domain_data[domain].get(fw["id"])
                        if d and d["total"] > 0:
                            scores.append({
                                "score":  round(d["passed"] / d["total"] * 100),
                                "passed": d["passed"],
                                "total":  d["total"],
                            })
                        else:
                            scores.append(None)
                    if any(s is not None for s in scores):
                        domains_out.append({"label": domain, "scores": scores})

                data["cross_compliance"] = {
                    "frameworks": active_fws,
                    "domains":    domains_out,
                }
            except Exception as e:
                data["_debug"]["cross_compliance"] = str(e)
                conn.rollback()

            # ── 7. Disaster-recovery restore-test results ────────────
            try:
                cur.execute("""
                    SELECT resource_type, resource_name, rpo_seconds, rto_seconds,
                           data_integrity_match, tested_at
                    FROM dr_test_results
                    WHERE cloud_account_id = %s
                    ORDER BY tested_at DESC
                """, (account_id,))
                data["dr_test_results"] = [
                    {
                        "resource_type":        row[0],
                        "resource_name":        row[1],
                        "rpo_seconds":          row[2],
                        "rto_seconds":          row[3],
                        "data_integrity_match": row[4],
                        "tested_at":            row[5].isoformat() if row[5] else None,
                    }
                    for row in cur.fetchall()
                ]
            except Exception as e:
                data["_debug"]["dr_test_results"] = str(e)
                conn.rollback()

    except Exception as e:
        data["_debug"]["outer"] = str(e)
    finally:
        try:
            conn.close()
        except Exception:
            pass

    return {
        "statusCode": 200,
        "headers": {**CORS, "Content-Type": "application/json"},
        "body": json.dumps(data),
    }
