"""
Issue #266, framework-specific audits: an external auditor chooses the frameworks they audit and sees only those,
read-only, for the cloud accounts in their engagement's scope. Everything else stays closed.

Against a real PostgreSQL with the real migrations (007, 029, 045) and the real dashboard Lambda
(get-dashboard-data/lambda_function.py). Needs NIAGAROS_PGTEST_DSN (see test_governance_handler.py).
"""
import importlib.util
import json
import os
import sys
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

BACKEND = Path(__file__).resolve().parent.parent
REPO = BACKEND.parent
sys.path.insert(0, str(BACKEND / "src"))
psycopg2 = pytest.importorskip("psycopg2")

DSN = os.environ.get("NIAGAROS_PGTEST_DSN", "")
pytestmark = pytest.mark.skipif(not DSN, reason="blocked: set NIAGAROS_PGTEST_DSN to a throwaway PostgreSQL")

SCHEMA = ["tests/fixtures/ciem_schema.sql", "tests/fixtures/base_schema.sql", "migrations/002_organizations_and_team.sql",
          "migrations/026_enterprise.sql", "tests/fixtures/security_agents_schema.sql",
          "migrations/007_audit_engagements.sql", "migrations/029_engagement_closed_at.sql",
          "migrations/045_engagement_frameworks.sql", "migrations/045_engagement_frameworks.sql"]  # twice: re-runnable

AUDITOR = "auditor@firm.test"


def _load_dashboard():
    spec = importlib.util.spec_from_file_location("dash_lambda", REPO / "get-dashboard-data" / "lambda_function.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


dash = _load_dashboard()


@pytest.fixture(scope="module")
def conn():
    name = f"auditfw_test_{uuid.uuid4().hex[:8]}"
    admin = psycopg2.connect(DSN)
    admin.autocommit = True
    admin.cursor().execute(f"CREATE DATABASE {name}")
    c = psycopg2.connect(DSN.rsplit("/", 1)[0] + "/" + name)
    c.autocommit = True
    for f in SCHEMA:
        c.cursor().execute((BACKEND / f).read_text(encoding="utf-8"))
    c.cursor().execute("ALTER TABLE cloud_accounts ADD COLUMN IF NOT EXISTS last_scan_at TIMESTAMP")
    c.autocommit = False
    yield c
    c.close()
    admin.cursor().execute(f"DROP DATABASE {name} WITH (FORCE)")
    admin.close()


class _NoClose:
    def __init__(self, c):
        self._c = c

    def __getattr__(self, k):
        return getattr(self._c, k)

    def close(self):
        pass


def _finding(cur, resource, check, framework, severity="HIGH", result="FAIL"):
    cur.execute("""INSERT INTO findings (resource_id, check_id, title, severity, result, framework)
                   VALUES (%s, %s, %s, %s, %s, %s)""", (resource, check, check, severity, result, framework))


@pytest.fixture(scope="module")
def world(conn):
    with conn.cursor() as cur:
        cur.execute("INSERT INTO organizations (name, owner_email) VALUES ('Audited', 'owner@audited.test') RETURNING id")
        org = cur.fetchone()[0]
        cur.execute("INSERT INTO cloud_accounts (owner_email, account_id, account_name, last_scan_at) "
                    "VALUES ('owner@audited.test', '111122223333', 'prod', NOW()) RETURNING id")
        in_scope = str(cur.fetchone()[0])
        cur.execute("INSERT INTO cloud_accounts (owner_email, account_id, account_name) "
                    "VALUES ('owner@audited.test', '444455556666', 'hr') RETURNING id")
        out_of_scope = str(cur.fetchone()[0])
        for acct in (in_scope, out_of_scope):
            cur.execute("INSERT INTO resources (cloud_account_id, resource_type, resource_id, resource_name) "
                        "VALUES (%s, 'iam_account', 'acct', 'account') RETURNING id", (acct,))
            res = cur.fetchone()[0]
            _finding(cur, res, "ISO-A.8.5", "ISO 27001:2022")
            _finding(cur, res, "SOC2-CC6.1", "SOC2")
            _finding(cur, res, "IAM_root_mfa", None, severity="CRITICAL")   # a core finding, no framework
        cur.execute("INSERT INTO users (cognito_sub, email) VALUES (%s, 'owner@audited.test')", (uuid.uuid4().hex,))
        cur.execute("SELECT id FROM users WHERE email = 'owner@audited.test'")
        owner_id = cur.fetchone()[0]

        def engagement(name, end, closed=False):
            cur.execute("INSERT INTO audit_engagements (organization_id, name, end_date, created_by, closed_at) "
                        "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                        (org, name, end, owner_id, datetime.now(timezone.utc) if closed else None))
            return str(cur.fetchone()[0])

        active = engagement("ISO audit 2026", date.today() + timedelta(days=30))
        cur.execute("INSERT INTO engagement_scope VALUES (%s, %s)", (active, in_scope))
        cur.execute("INSERT INTO engagement_auditors (engagement_id, email) VALUES (%s, %s)", (active, AUDITOR))
        cur.execute("INSERT INTO engagement_frameworks (engagement_id, framework_key, selected_by) VALUES (%s, 'iso27001', %s)",
                    (active, AUDITOR))

        closed = engagement("Old audit", date.today() + timedelta(days=30), closed=True)
        cur.execute("INSERT INTO engagement_scope VALUES (%s, %s)", (closed, in_scope))
        cur.execute("INSERT INTO engagement_auditors (engagement_id, email) VALUES (%s, 'former@firm.test')", (closed,))
        cur.execute("INSERT INTO engagement_frameworks (engagement_id, framework_key) VALUES (%s, 'iso27001')", (closed,))
    conn.commit()
    return {"in": in_scope, "out": out_of_scope, "engagement": active, "closed": closed}


def call(conn, email, **qs):
    with patch.object(dash, "get_db_connection", return_value=_NoClose(conn)), \
         patch.object(dash, "get_authenticated_email", return_value=email):
        r = dash.lambda_handler({"httpMethod": "GET", "queryStringParameters": qs or None}, None)
    return r["statusCode"], json.loads(r["body"])


def test_auditor_sees_only_the_chosen_framework_for_the_account_in_scope(conn, world):
    status, body = call(conn, AUDITOR, account_id=world["in"], auditor_framework="iso27001")
    assert status == 200
    assert {f["framework"] for f in body["findings"]} == {"ISO 27001:2022"}
    assert [a["id"] for a in body["accounts"]] == [world["in"]]          # never the account outside the scope
    assert body["auditor"]["read_only"] is True and body["auditor"]["framework"] == "iso27001"
    assert body["dr_test_results"] == [] and "cross_compliance" not in body   # no restore tests, no heatmap


def test_account_defaults_to_the_scope(conn, world):
    status, body = call(conn, AUDITOR, auditor_framework="iso27001")
    assert status == 200 and body["account_name"] == "prod"


def test_every_opened_page_is_logged(conn, world):
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM engagement_activity_log WHERE engagement_id = %s AND action = 'framework_viewed'",
                    (world["engagement"],))
        before = cur.fetchone()[0]
    call(conn, AUDITOR, account_id=world["in"], auditor_framework="iso27001")
    with conn.cursor() as cur:
        cur.execute("SELECT details FROM engagement_activity_log WHERE engagement_id = %s AND action = 'framework_viewed' "
                    "ORDER BY created_at DESC LIMIT 1", (world["engagement"],))
        details = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM engagement_activity_log WHERE engagement_id = %s AND action = 'framework_viewed'",
                    (world["engagement"],))
        assert cur.fetchone()[0] == before + 1
    assert details == {"framework": "iso27001", "cloud_account_id": world["in"]}


def test_a_framework_the_auditor_did_not_choose_stays_closed(conn, world):
    status, body = call(conn, AUDITOR, account_id=world["in"], auditor_framework="soc2")
    assert status == 403 and body["code"] == "auditor_framework_not_selected"
    assert "findings" not in body


def test_an_account_outside_the_scope_stays_closed(conn, world):
    status, body = call(conn, AUDITOR, account_id=world["out"], auditor_framework="iso27001")
    assert status == 403 and body["code"] == "auditor_scope"


def test_an_unknown_framework_key_is_refused(conn, world):
    status, body = call(conn, AUDITOR, account_id=world["in"], auditor_framework="everything")
    assert status == 403 and body["code"] == "auditor_framework_unknown"


def test_without_the_framework_parameter_the_auditor_gets_no_dashboard(conn, world):
    """The full dashboard (core findings, RTO/restore tests, heatmap) is for members only."""
    status, body = call(conn, AUDITOR, account_id=world["in"])
    assert status == 403 and "findings" not in body


def test_the_audit_dashboard_holds_only_the_chosen_frameworks_and_their_own_numbers(conn, world):
    """The auditor's dashboard: the normal dashboard, filled with nothing but the frameworks they chose. No core
    finding (the CRITICAL root-MFA row), no SOC 2, and the cards and severity split counted from those rows only."""
    status, body = call(conn, AUDITOR, account_id=world["in"], auditor_framework="dashboard")
    assert status == 200
    assert {f["framework"] for f in body["findings"]} == {"ISO 27001:2022"}
    assert body["services"] == [{"service": "ISO27001", "total": 1, "passed": 0, "failed": 1, "score": 0.0,
                                 "last_verified": None, "is_stale": False}]
    assert body["total"]["total"] == 1 and body["total"]["failed"] == 1
    assert body["by_severity"] == {"HIGH": {"total": 1, "passed": 0, "failed": 1}}   # no CRITICAL: that is not theirs
    assert body["auditor"]["framework"] == "dashboard" and body["auditor"]["frameworks"] == ["iso27001"]
    assert body["dr_test_results"] == [] and "cross_compliance" not in body
    with conn.cursor() as cur:
        cur.execute("SELECT details FROM engagement_activity_log WHERE engagement_id = %s AND action = 'framework_viewed' "
                    "ORDER BY created_at DESC LIMIT 1", (world["engagement"],))
        assert cur.fetchone()[0] == {"framework": "dashboard", "cloud_account_id": world["in"]}


def test_the_audit_dashboard_needs_a_choice_and_the_scope(conn, world):
    status, body = call(conn, AUDITOR, account_id=world["out"], auditor_framework="dashboard")
    assert status == 403 and body["code"] == "auditor_scope"
    with conn.cursor() as cur:
        cur.execute("DELETE FROM engagement_frameworks WHERE engagement_id = %s RETURNING framework_key", (world["engagement"],))
        removed = [r[0] for r in cur.fetchall()]
    conn.commit()
    try:
        status, body = call(conn, AUDITOR, account_id=world["in"], auditor_framework="dashboard")
        assert status == 403 and body["code"] == "auditor_framework_not_selected" and "findings" not in body
    finally:
        with conn.cursor() as cur:
            for k in removed:
                cur.execute("INSERT INTO engagement_frameworks (engagement_id, framework_key) VALUES (%s, %s)",
                            (world["engagement"], k))
        conn.commit()


def test_a_closed_engagement_gives_nothing(conn, world):
    status, _ = call(conn, "former@firm.test", account_id=world["in"], auditor_framework="iso27001")
    assert status == 403


def test_a_member_is_not_affected_by_the_parameter(conn, world):
    status, body = call(conn, "owner@audited.test", account_id=world["in"], auditor_framework="iso27001")
    assert status == 200 and "auditor" not in body
    assert {f["framework"] for f in body["findings"]} == {"ISO 27001:2022", "SOC2", ""}   # the normal, full list


# ── the auditor's own choice (api/auditor_handler.py + config/database.py) ──────────────────────────────────────

@pytest.fixture()
def db(conn):
    from config.database import Database
    d = Database.__new__(Database)
    d.conn = conn
    return d


def _event(method, path, body=None):
    return {"requestContext": {"http": {"method": method}}, "rawPath": path, "pathParameters": {},
            "body": json.dumps(body) if body is not None else None}


def run_auditor(db, event, email=AUDITOR):
    from api import auditor_handler
    with patch.object(auditor_handler, "Database", return_value=db), \
         patch.object(auditor_handler, "_get_authenticated_email", return_value=email), \
         patch.object(db, "close", lambda: None):
        r = auditor_handler.lambda_handler(event, None)
    return r["statusCode"], json.loads(r["body"])


def test_the_auditor_lists_the_catalogue_with_their_choice(db, world):
    status, body = run_auditor(db, _event("GET", "/auditor/frameworks"))
    assert status == 200 and body["selected"] == ["iso27001"]
    keys = [i["key"] for g in body["catalog"] for i in g["items"]]
    assert len(keys) == 28 and len(set(keys)) == 28
    assert [i for g in body["catalog"] for i in g["items"] if i["selected"]] == [{"key": "iso27001", "name": "ISO 27001", "selected": True}]


def test_the_auditor_chooses_frameworks_and_the_choice_is_logged(conn, db, world):
    status, body = run_auditor(db, _event("PUT", "/auditor/frameworks", {"frameworks": ["soc2", "ISO27001", "soc2"]}))
    assert status == 200 and body["selected"] == ["iso27001", "soc2"]
    with conn.cursor() as cur:
        cur.execute("SELECT details FROM engagement_activity_log WHERE engagement_id = %s AND action = 'frameworks_selected' "
                    "ORDER BY created_at DESC LIMIT 1", (world["engagement"],))
        assert cur.fetchone()[0] == {"frameworks": ["iso27001", "soc2"], "added": ["soc2"], "removed": []}
    # ...and SOC 2 now opens through the dashboard API
    status, page = call(conn, AUDITOR, account_id=world["in"], auditor_framework="soc2")
    assert status == 200 and {f["framework"] for f in page["findings"]} == {"SOC2"}
    # Removing it closes it again.
    run_auditor(db, _event("PUT", "/auditor/frameworks", {"frameworks": ["iso27001"]}))
    assert call(conn, AUDITOR, account_id=world["in"], auditor_framework="soc2")[0] == 403


def test_saving_the_same_choice_writes_no_log_line(conn, db, world):
    run_auditor(db, _event("PUT", "/auditor/frameworks", {"frameworks": ["iso27001"]}))
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM engagement_activity_log WHERE action = 'frameworks_selected'")
        n = cur.fetchone()[0]
    run_auditor(db, _event("PUT", "/auditor/frameworks", {"frameworks": ["iso27001"]}))
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM engagement_activity_log WHERE action = 'frameworks_selected'")
        assert cur.fetchone()[0] == n


@pytest.mark.parametrize("body", [{"frameworks": ["iso27001", "everything"]}, {"frameworks": "iso27001"},
                                  {"frameworks": [1]}, {}])
def test_bad_choices_are_refused_and_change_nothing(db, world, body):
    status, _ = run_auditor(db, _event("PUT", "/auditor/frameworks", body))
    assert status == 400
    assert db.list_engagement_frameworks(world["engagement"]) == ["iso27001"]


def test_someone_without_an_engagement_cannot_choose(db, world):
    assert run_auditor(db, _event("PUT", "/auditor/frameworks", {"frameworks": ["soc2"]}), email="former@firm.test")[0] == 401
    assert run_auditor(db, _event("GET", "/auditor/frameworks"), email="nobody@x.test")[0] == 401


def test_the_scope_answer_carries_the_choice(db, world):
    status, body = run_auditor(db, _event("GET", "/auditor/scope"))
    assert status == 200 and body["frameworks"] == ["iso27001"]


def test_the_admin_list_shows_what_is_audited(db, world, conn):
    with conn.cursor() as cur:
        cur.execute("SELECT organization_id FROM audit_engagements WHERE id = %s", (world["engagement"],))
        org = str(cur.fetchone()[0])
    rows = {e["id"]: e for e in db.list_organization_engagements(org)}
    assert rows[world["engagement"]]["frameworks"] == ["iso27001"]
