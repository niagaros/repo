"""
Who may see security paths (attack paths, privilege-escalation paths, Security Agents), and first + last name being
required for every person (Stefan, 25 Nov 2026). Against a real PostgreSQL with the real migrations, including 044.
Needs NIAGAROS_PGTEST_DSN (see test_governance_handler.py).
"""
import json
import os
import sys
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND / "src"))
psycopg2 = pytest.importorskip("psycopg2")

DSN = os.environ.get("NIAGAROS_PGTEST_DSN", "")
pytestmark = pytest.mark.skipif(not DSN, reason="blocked: set NIAGAROS_PGTEST_DSN to a throwaway PostgreSQL")

SCHEMA = ["tests/fixtures/ciem_schema.sql", "tests/fixtures/base_schema.sql", "migrations/002_organizations_and_team.sql",
          "migrations/024_security_audit_log.sql", "migrations/026_enterprise.sql",
          "migrations/044_security_role_and_names.sql", "migrations/044_security_role_and_names.sql"]  # twice: re-runnable


@pytest.fixture(scope="module")
def conn():
    name = f"paths_test_{uuid.uuid4().hex[:8]}"
    admin = psycopg2.connect(DSN)
    admin.autocommit = True
    admin.cursor().execute(f"CREATE DATABASE {name}")
    c = psycopg2.connect(DSN.rsplit("/", 1)[0] + "/" + name)
    c.autocommit = True
    for f in SCHEMA:
        c.cursor().execute((BACKEND / f).read_text(encoding="utf-8"))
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

    def __enter__(self):          # "with conn:" commits or rolls back, like the real connection
        return self._c.__enter__()

    def __exit__(self, *exc):
        return self._c.__exit__(*exc)


def _user(cur, email, role="admin", status="active"):
    cur.execute("INSERT INTO users (cognito_sub, email) VALUES (%s, %s)", (uuid.uuid4().hex, email))
    cur.execute("UPDATE users SET role = %s, status = %s WHERE email = %s", (role, status, email))


@pytest.fixture(scope="module")
def world(conn):
    with conn.cursor() as cur:
        cur.execute("INSERT INTO cloud_accounts (owner_email, account_id) VALUES ('owner@a.test', '111122223333') RETURNING id")
        a = str(cur.fetchone()[0])
        cur.execute("INSERT INTO cloud_accounts (owner_email, account_id) VALUES ('lowered@b.test', '444455556666') RETURNING id")
        b = str(cur.fetchone()[0])
        cur.execute("INSERT INTO cloud_accounts (owner_email, account_id) VALUES ('gone@c.test', '777788889999') RETURNING id")
        c = str(cur.fetchone()[0])
        _user(cur, "owner@a.test")
        _user(cur, "lowered@b.test", role="viewer")     # account owner whose own team role was lowered
        _user(cur, "gone@c.test", status="deactivated")  # offboarded owner
        cur.execute("INSERT INTO organizations (name, owner_email) VALUES ('Acme', 'orgowner@x.test') RETURNING id")
        org = cur.fetchone()[0]
        cur.execute("INSERT INTO business_units (organization_id, name) VALUES (%s, 'Payments') RETURNING id", (org,))
        u1 = cur.fetchone()[0]
        cur.execute("INSERT INTO business_units (organization_id, name) VALUES (%s, 'Other') RETURNING id", (org,))
        u2 = cur.fetchone()[0]
        cur.execute("INSERT INTO bu_accounts (business_unit_id, cloud_account_id) VALUES (%s, %s)", (u1, a))
        for email, role, unit in (("orgadmin@x.test", "org_admin", None), ("sec@x.test", "security", None),
                                  ("secu1@x.test", "security", u1), ("secu2@x.test", "security", u2),
                                  ("bua@x.test", "bu_admin", u1), ("view@x.test", "viewer", u1)):
            cur.execute("INSERT INTO org_members (organization_id, email, role, business_unit_id) VALUES (%s, %s, %s, %s)",
                        (org, email, role, unit))
    conn.commit()
    return {"a": a, "b": b, "c": c, "org": str(org), "u1": str(u1), "u2": str(u2)}


# ── who may see security paths ────────────────────────────────────────────────

@pytest.mark.parametrize("email,expected", [
    ("owner@a.test", True),       # account owner (admin)
    ("OWNER@A.TEST", True),       # e-mail case does not matter
    ("orgowner@x.test", True),    # owner of the organization the account is in
    ("orgadmin@x.test", True),
    ("sec@x.test", True),         # Security, whole organization
    ("secu1@x.test", True),       # Security in the unit that holds the account
    ("secu2@x.test", False),      # Security in another unit: no access to this account at all
    ("bua@x.test", False),        # business-unit admin: manages, but no security paths
    ("view@x.test", False),
    ("stranger@y.test", False),
    ("", False),
])
def test_who_may_see_security_paths(conn, world, email, expected):
    from collectors.aws.scanner.tenant_auth import may_view_security_paths
    with conn.cursor() as cur:
        assert may_view_security_paths(cur, email, world["a"]) is expected


def test_an_owner_whose_role_was_lowered_or_who_left_does_not_see_paths(conn, world):
    from collectors.aws.scanner.tenant_auth import may_view_security_paths
    with conn.cursor() as cur:
        assert may_view_security_paths(cur, "lowered@b.test", world["b"]) is False
        assert may_view_security_paths(cur, "gone@c.test", world["c"]) is False


def test_an_owner_without_a_team_row_keeps_seeing_paths(conn):
    """Owners from before teams existed (no users row) must not lose what they had."""
    from collectors.aws.scanner.tenant_auth import may_view_security_paths
    with conn.cursor() as cur:
        cur.execute("INSERT INTO cloud_accounts (owner_email, account_id) VALUES ('legacy@d.test', '121212121212') RETURNING id")
        acct = str(cur.fetchone()[0])
        assert may_view_security_paths(cur, "legacy@d.test", acct) is True
    conn.rollback()


def test_bad_input_and_the_emergency_switch(conn, world):
    from collectors.aws.scanner.tenant_auth import may_view_security_paths
    with conn.cursor() as cur:
        assert may_view_security_paths(cur, "owner@a.test", "not-a-uuid") is False
        assert may_view_security_paths(cur, "owner@a.test", "' OR 1=1 --") is False
        with patch.dict(os.environ, {"TENANT_AUTH_ENFORCE": "0"}):
            assert may_view_security_paths(cur, "view@x.test", world["a"]) is True


def test_the_security_role_reads_but_cannot_change(conn, world):
    from collectors.aws.scanner.tenant_auth import account_allowed
    with conn.cursor() as cur:
        assert account_allowed(cur, "sec@x.test", world["a"]) is True
        assert account_allowed(cur, "sec@x.test", world["a"], write=True) is False


def test_the_database_only_accepts_known_member_roles(conn, world):
    with conn.cursor() as cur, pytest.raises(psycopg2.errors.CheckViolation):
        cur.execute("INSERT INTO org_members (organization_id, email, role) VALUES (%s, 'x@x.test', 'superuser')", (world["org"],))
    conn.rollback()


# ── enterprise: invite with first + last name, Security role ─────────────────

def _enterprise(conn, email, body):
    from collectors.aws.scanner import enterprise_handler as h
    event = {"httpMethod": "POST", "headers": {"Authorization": "Bearer t"}, "body": json.dumps(body)}
    with patch.object(h, "_get_connection", return_value=_NoClose(conn)), patch.object(h, "authenticate", return_value=email), \
            patch.object(h, "_invite_email", return_value={"sent": False, "reason": "test"}):
        r = h.handler(event, None)
    return r["statusCode"], json.loads(r["body"])


def _enterprise_overview(conn, email):
    from collectors.aws.scanner import enterprise_handler as h
    event = {"httpMethod": "GET", "headers": {"Authorization": "Bearer t"}, "queryStringParameters": {"organizations": "1"}}
    with patch.object(h, "_get_connection", return_value=_NoClose(conn)), patch.object(h, "authenticate", return_value=email):
        r = h.handler(event, None)
    return json.loads(r["body"])


@pytest.mark.parametrize("first,last,error", [
    (None, "Smit", "First name is required"),
    ("Sam", "", "Last name is required"),
    ("Sam", "<script>", "Last name must be"),
    ("12", "Smit", "First name must be"),
    ("S" * 101, "Smit", "First name must be"),
])
def test_an_invite_needs_a_real_first_and_last_name(conn, world, first, last, error):
    s, d = _enterprise(conn, "orgowner@x.test", {"action": "invite_member", "organization_id": world["org"], "email": "new@x.test",
                                                 "role": "security", "first_name": first, "last_name": last})
    assert s == 400 and error in d["error"]


def test_security_can_be_invited_for_the_whole_organization_with_names(conn, world):
    s, d = _enterprise(conn, "orgowner@x.test", {"action": "invite_member", "organization_id": world["org"], "email": "anna@x.test",
                                                 "role": "security", "first_name": "  Anna ", "last_name": "de  Vries"})
    assert s == 200, d
    org = next(o for o in _enterprise_overview(conn, "orgowner@x.test")["organizations"] if o["id"] == world["org"])
    m = next(m for m in org["members"] if m["email"] == "anna@x.test")
    assert (m["role"], m["business_unit_id"], m["first_name"], m["last_name"]) == ("security", None, "Anna", "de Vries")


def test_viewers_still_need_a_business_unit(conn, world):
    s, d = _enterprise(conn, "orgowner@x.test", {"action": "invite_member", "organization_id": world["org"], "email": "v2@x.test",
                                                 "role": "viewer", "first_name": "Vera", "last_name": "Visser"})
    assert s == 400 and "business_unit_id" in d["error"]


def test_only_managers_invite_and_a_member_can_be_moved_to_security(conn, world):
    s, _ = _enterprise(conn, "sec@x.test", {"action": "invite_member", "organization_id": world["org"], "email": "z@x.test",
                                            "role": "viewer", "business_unit_id": world["u1"], "first_name": "Zoe", "last_name": "Zon"})
    assert s == 403, "the Security role cannot invite people"
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM org_members WHERE email = 'view@x.test'")
        mid = str(cur.fetchone()[0])
    s, _ = _enterprise(conn, "orgowner@x.test", {"action": "update_member", "member_id": mid, "role": "security"})
    assert s == 200
    from collectors.aws.scanner.tenant_auth import may_view_security_paths
    with conn.cursor() as cur:
        assert may_view_security_paths(cur, "view@x.test", world["a"]) is True
        cur.execute("UPDATE org_members SET role = 'viewer' WHERE id = %s", (mid,))
    conn.commit()


# ── profile: first + last name required ──────────────────────────────────────

def _profile(conn, email, method, body=None):
    from api import profile_handler as p
    event = {"requestContext": {"http": {"method": method}}, "rawPath": "/default/profile",
             "headers": {"Authorization": "Bearer t"}, "body": json.dumps(body) if body is not None else None}
    with patch.object(p, "get_db_connection", return_value=_NoClose(conn)), patch.object(p, "get_authenticated_email", return_value=email):
        r = p.lambda_handler(event, None)
    return r["statusCode"], json.loads(r["body"])


def test_a_new_profile_needs_both_names(conn, world):
    s, d = _profile(conn, "owner@a.test", "GET")
    assert s == 200 and d["name_required"] is True
    s, d = _profile(conn, "owner@a.test", "PATCH", {"phone": "+31 6 1"})
    assert s == 400 and d["error"] == "First name is required"
    s, d = _profile(conn, "owner@a.test", "PATCH", {"first_name": "Olga", "last_name": " "})
    assert s == 400 and d["error"] == "Last name is required"
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM user_profiles WHERE email = 'owner@a.test'")
        assert cur.fetchone()[0] == 0, "a refused update must not leave a half profile"


def test_saving_both_names_fills_the_profile_and_the_team_list(conn, world):
    s, d = _profile(conn, "owner@a.test", "PATCH", {"first_name": " Olga ", "last_name": "Owner", "phone": "+31 6 1"})
    assert s == 200, d
    s, d = _profile(conn, "owner@a.test", "GET")
    assert (d["first_name"], d["last_name"], d["full_name"], d["name_required"]) == ("Olga", "Owner", "Olga Owner", False)
    with conn.cursor() as cur:
        cur.execute("SELECT full_name FROM users WHERE email = 'owner@a.test'")
        assert cur.fetchone()[0] == "Olga Owner"
    # Later updates of other fields keep the names; emptying a name is refused.
    assert _profile(conn, "owner@a.test", "PATCH", {"phone": "+31 6 2"})[0] == 200
    s, d = _profile(conn, "owner@a.test", "PATCH", {"last_name": ""})
    assert s == 400
    assert _profile(conn, "owner@a.test", "GET")[1]["last_name"] == "Owner"


def test_an_older_app_that_sends_full_name_still_works(conn, world):
    s, d = _profile(conn, "lowered@b.test", "PATCH", {"full_name": "Lars van Leeuwen"})
    assert s == 200, d
    d = _profile(conn, "lowered@b.test", "GET")[1]
    assert (d["first_name"], d["last_name"]) == ("Lars", "van Leeuwen")
    s, d = _profile(conn, "gone@c.test", "PATCH", {"full_name": "Prince"})
    assert s == 400 and d["error"] == "Last name is required"


def test_errors_are_not_leaked(conn):
    from api import profile_handler as p
    event = {"requestContext": {"http": {"method": "GET"}}, "rawPath": "/default/profile", "headers": {"Authorization": "Bearer t"}}
    with patch.object(p, "get_db_connection", side_effect=RuntimeError("password authentication failed for user x")), \
            patch.object(p, "get_authenticated_email", return_value="owner@a.test"):
        r = p.lambda_handler(event, None)
    assert r["statusCode"] == 500 and "password" not in r["body"]


# ── team invites carry the name into the profile ─────────────────────────────

def test_an_accepted_invite_gives_the_person_the_name_the_admin_entered(conn, world):
    from config import database
    db = database.Database.__new__(database.Database)
    db.conn = conn
    with conn.cursor() as cur:
        cur.execute("SELECT organization_id, id FROM users WHERE email = 'owner@a.test'")
        org, admin_id = cur.fetchone()
        _user(cur, "newbie@a.test")
        cur.execute("SELECT id FROM users WHERE email = 'newbie@a.test'")
        newbie = str(cur.fetchone()[0])
    conn.commit()
    db.create_team_invite(str(org), "newbie@a.test", "security", str(admin_id), first_name="Nina", last_name="Nieuw")
    assert db.list_pending_invites(str(org))[0]["first_name"] == "Nina"
    assert db.accept_pending_invite(newbie, "newbie@a.test") == {"organization_id": str(org), "role": "security"}
    assert db.get_user_names("newbie@a.test") == {"first_name": "Nina", "last_name": "Nieuw"}
    members = {m["email"]: m for m in db.get_organization_members(str(org))}
    assert members["newbie@a.test"]["full_name"] == "Nina Nieuw" and members["newbie@a.test"]["last_name"] == "Nieuw"
    # A person who already entered their own name keeps it.
    db.set_user_names("newbie@a.test", "Nina", "Eigen")
    db.set_user_names("newbie@a.test", "Other", "Name", only_if_missing=True)
    assert db.get_user_names("newbie@a.test") == {"first_name": "Nina", "last_name": "Eigen"}


def test_profile_only_trusts_tokens_from_the_niagaros_pool():
    """Codex review: GetUser accepts tokens from any user pool; a foreign pool could claim anyone's e-mail."""
    import base64
    from unittest.mock import MagicMock
    from api import profile_handler as p

    def token(iss, use="access"):
        body = base64.urlsafe_b64encode(json.dumps({"iss": iss, "token_use": use}).encode()).decode().rstrip("=")
        return f"x.{body}.sig"
    ours = f"https://cognito-idp.eu-west-1.amazonaws.com/{p.USER_POOL_ID}"
    cognito = MagicMock()
    cognito.get_user.return_value = {"UserAttributes": [{"Name": "email", "Value": "victim@a.test"}]}
    with patch.object(p.boto3, "client", return_value=cognito):
        ev = lambda t: {"headers": {"Authorization": f"Bearer {t}"}}  # noqa: E731
        assert p.get_authenticated_email(ev(token("https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_Attacker"))) is None
        assert p.get_authenticated_email(ev(token(ours, use="id"))) is None
        assert p.get_authenticated_email(ev("not-a-jwt")) is None
        assert cognito.get_user.call_count == 0, "a foreign token is refused before Cognito is asked"
        assert p.get_authenticated_email(ev(token(ours))) == "victim@a.test"


def test_a_lowered_owner_cannot_give_paths_back_to_themselves_through_an_organization(conn, world):
    """Codex review round 2: owning a new organization and assigning the account to it must not undo a lowered role."""
    from collectors.aws.scanner.tenant_auth import may_view_security_paths
    s, d = _enterprise(conn, "lowered@b.test", {"action": "create_organization", "name": "Mine"})
    assert s == 200, d
    org = d["id"]
    s, d = _enterprise(conn, "lowered@b.test", {"action": "create_business_unit", "organization_id": org, "name": "Me"})
    assert s == 200, d
    bu = d["id"]
    s, d = _enterprise(conn, "lowered@b.test", {"action": "assign_account", "business_unit_id": bu, "cloud_account_id": world["b"]})
    assert s == 200, d
    with conn.cursor() as cur:
        assert may_view_security_paths(cur, "lowered@b.test", world["b"]) is False
        # The same holds for someone deactivated in their team who is an org admin elsewhere.
        cur.execute("INSERT INTO org_members (organization_id, email, role) VALUES (%s, 'gone@c.test', 'org_admin')", (world["org"],))
        assert may_view_security_paths(cur, "gone@c.test", world["a"]) is False
    conn.rollback()
