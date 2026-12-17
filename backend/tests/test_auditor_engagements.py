"""
Tests for issue #266 ("Invite Auditors") — audit_engagements schema
(Database methods) and api/auditor_handler.py business logic.

Same _get_authenticated_email() as test_team_invite.py — now really
implemented (see team_handler.py), still mocked out in most tests here
so the rest of the logic can be verified independently of it.

Run from the repo root:
    .venv-test/Scripts/python.exe -I -m pytest backend/tests -v
"""
import hashlib
import json
from datetime import date, timedelta
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

BACKEND_SRC = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(BACKEND_SRC))


# ── config/database.py new methods ──────────────────────────────────────

class TestDatabaseEngagementMethods:
    def _make_db(self):
        from config import database
        with patch.object(database, "_get_credentials", return_value={
            "host": "x", "database": "x", "username": "x", "password": "x",
        }), patch.object(database, "psycopg2") as mock_pg:
            mock_conn = MagicMock()
            mock_pg.connect.return_value = mock_conn
            db = database.Database()
        return db, mock_conn

    def test_create_audit_engagement_inserts_scope_and_auditors(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = ("engagement-1",)

        engagement_id = db.create_audit_engagement(
            organization_id="org1", name="Q4 SOC2 Audit", end_date="2026-12-31",
            created_by="u1", cloud_account_ids=["acct-1", "acct-2"],
            auditor_emails=["Auditor@Firm.com"],
        )

        assert engagement_id == "engagement-1"
        insert_calls = [c for c in cur.execute.call_args_list if "INSERT" in c[0][0]]
        assert len(insert_calls) == 4  # engagement + 2 scope rows + 1 auditor row
        # emails are normalized (stripped/lowered) before storage
        assert insert_calls[-1][0][1] == ("engagement-1", "auditor@firm.com")
        mock_conn.commit.assert_called_once()

    def test_get_engagement_found_and_scoped(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = ("e1", "Q4 Audit", "2026-12-31")

        engagement = db.get_engagement("e1", "org1")

        assert engagement == {"id": "e1", "name": "Q4 Audit", "end_date": "2026-12-31"}
        sql, params = cur.execute.call_args[0]
        assert params == ("e1", "org1")

    def test_get_engagement_none_when_wrong_organization(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = None

        assert db.get_engagement("e1", "some-other-org") is None

    def test_list_organization_engagements_maps_active_flag(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchall.return_value = [
            ("e1", "Q4 Audit", "2026-01-01", "2026-12-31", True, None),
            ("e2", "Old Audit", "2025-01-01", "2025-06-01", False, None),
        ]

        engagements = db.list_organization_engagements("org1")

        assert engagements[0]["active"] is True
        assert engagements[1]["active"] is False

    def test_list_organization_engagements_separates_closed_from_expired(self):
        """An engagement that ran its course and one that was ended early
        both stop granting access, but only the second is somebody's
        decision — and that is the one an auditor may ask about later."""
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchall.return_value = [
            ("e1", "Ended early", "2026-01-01", "2026-12-31", False, "2026-10-08 09:00:00"),
            ("e2", "Ran its course", "2025-01-01", "2025-06-01", False, None),
        ]

        engagements = db.list_organization_engagements("org1")

        assert engagements[0]["active"] is False
        assert engagements[0]["closed_at"] == "2026-10-08 09:00:00"
        assert engagements[1]["active"] is False
        assert engagements[1]["closed_at"] is None

    def test_close_engagement_is_scoped_to_the_organization(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.rowcount = 1

        assert db.close_engagement("e1", "org1") is True

        sql, params = cur.execute.call_args[0]
        assert "organization_id = %s" in sql
        assert "closed_at IS NULL" in sql
        assert params == ("e1", "org1")

    def test_close_engagement_returns_false_when_already_closed(self):
        """Closing twice would overwrite the moment it actually ended, and
        that moment is part of the audit trail."""
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.rowcount = 0

        assert db.close_engagement("e1", "org1") is False

    def test_a_closed_engagement_grants_no_access(self):
        """The auditor lookup must exclude closed engagements, otherwise
        closing one would change nothing for the person holding it."""
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = None

        assert db.get_active_engagement_for_auditor("auditor@firm.com") is None

        sql = cur.execute.call_args[0][0]
        assert "closed_at IS NULL" in sql

    def test_get_active_engagement_for_auditor_found(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = ("e1", "org1", "Q4 Audit", "2026-12-31")

        engagement = db.get_active_engagement_for_auditor("auditor@firm.com")

        assert engagement == {"id": "e1", "organization_id": "org1", "name": "Q4 Audit", "end_date": "2026-12-31"}

    def test_get_active_engagement_for_auditor_none_when_expired_or_unknown(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = None

        assert db.get_active_engagement_for_auditor("nobody@firm.com") is None

    def test_list_engagement_scope_maps_rows(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchall.return_value = [("acct-1", "Prod AWS", "123456789012")]

        scope = db.list_engagement_scope("e1")

        assert scope == [{"id": "acct-1", "account_name": "Prod AWS", "account_id": "123456789012"}]

    def test_is_cloud_account_in_engagement_scope(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = (1,)

        assert db.is_cloud_account_in_engagement_scope("e1", "acct-1") is True

    def test_is_cloud_account_not_in_engagement_scope(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = None

        assert db.is_cloud_account_in_engagement_scope("e1", "acct-2") is False

    def test_create_evidence_request_returns_id_and_commits(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = ("req-1",)

        request_id = db.create_evidence_request("e1", "auditor@firm.com", "acct-2")

        assert request_id == "req-1"
        mock_conn.commit.assert_called_once()

    def test_resolve_evidence_request_approve_adds_to_scope(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = ("acct-2",)

        resolved = db.resolve_evidence_request("req-1", "e1", approve=True)

        assert resolved is True
        insert_calls = [c for c in cur.execute.call_args_list if "INSERT INTO engagement_scope" in c[0][0]]
        assert len(insert_calls) == 1
        assert insert_calls[0][0][1] == ("e1", "acct-2")

    def test_resolve_evidence_request_deny_does_not_touch_scope(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = ("acct-2",)

        resolved = db.resolve_evidence_request("req-1", "e1", approve=False)

        assert resolved is True
        insert_calls = [c for c in cur.execute.call_args_list if "INSERT INTO engagement_scope" in c[0][0]]
        assert len(insert_calls) == 0

    def test_resolve_evidence_request_false_when_not_pending(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = None

        assert db.resolve_evidence_request("req-1", "e1", approve=True) is False

    def test_log_and_get_engagement_activity(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchall.return_value = [
            ("auditor@firm.com", "evidence_downloaded", {"cloud_account_id": "acct-1"}, "2026-01-01T00:00:00"),
        ]

        db.log_engagement_activity("e1", "auditor@firm.com", "evidence_downloaded", {"cloud_account_id": "acct-1"})
        entries = db.get_engagement_activity("e1")

        assert entries == [{
            "auditor_email": "auditor@firm.com", "action": "evidence_downloaded",
            "details": {"cloud_account_id": "acct-1"}, "created_at": "2026-01-01T00:00:00",
        }]

    def test_get_cloud_account_compliance_reads_the_latest_snapshot(self):
        """The evidence comes from compliance_snapshots, which one scan writes
        as a whole. It used to come from cloud_accounts.compliance_score, a
        column written by whichever collector finished last — which is how an
        auditor came to be shown 100 out of 100 while the scan of that same
        moment had recorded eleven failures."""
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect = [
            ("Prod AWS",),
            (118, 107, 11, {"CRITICAL": {"passed": 13, "failed": 1}}, "2026-01-01T00:00:00", "scan"),
        ]

        result = db.get_cloud_account_compliance("acct-1")

        assert result["account_name"] == "Prod AWS"
        assert result["total_checks"] == 118
        assert result["passed"] == 107
        assert result["failed"] == 11
        assert result["by_severity"] == {"CRITICAL": {"passed": 13, "failed": 1}}
        assert result["measured_at"] == "2026-01-01T00:00:00"

    def test_get_cloud_account_compliance_without_a_scan_reports_nothing(self):
        """No snapshot means no evidence. Half-filling the record from another
        source is what caused the contradiction this replaced."""
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect = [("Prod AWS",), None]

        result = db.get_cloud_account_compliance("acct-1")

        assert result["account_name"] == "Prod AWS"
        assert result["total_checks"] is None
        assert result["failed"] is None
        assert result["measured_at"] is None

    def test_get_cloud_account_compliance_not_found(self):
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = None

        assert db.get_cloud_account_compliance("does-not-exist") is None

    def test_get_cloud_account_compliance_never_reads_the_old_column(self):
        """The column is still there and still being written by the collectors;
        this guards against quietly going back to it."""
        db, mock_conn = self._make_db()
        cur = mock_conn.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect = [("Prod AWS",), None]

        db.get_cloud_account_compliance("acct-1")

        uitgevoerd = " ".join(str(c) for c in cur.execute.call_args_list)
        assert "compliance_score" not in uitgevoerd
        assert "compliance_snapshots" in uitgevoerd


# ── api/auditor_handler.py ────────────────────────────────────────────

ADMIN = {"id": "u1", "email": "admin@acme.com", "organization_id": "org1", "role": "admin", "status": "active"}
VIEWER = {"id": "u2", "email": "viewer@acme.com", "organization_id": "org1", "role": "viewer", "status": "active"}
ORG_ACCOUNT_1 = {"id": "acct-1", "account_name": "Prod AWS", "account_id": "111111111111"}
ORG_ACCOUNT_2 = {"id": "acct-2", "account_name": "Staging AWS", "account_id": "222222222222"}
ACTIVE_ENGAGEMENT = {"id": "e1", "organization_id": "org1", "name": "Q4 Audit", "end_date": "2026-12-31"}


class TestHandleCreateEngagement:
    def _event(self, **overrides):
        body = {
            "name": "Q4 Audit", "end_date": "2026-12-31",
            "cloud_account_ids": ["acct-1"], "auditor_emails": ["auditor@firm.com"],
        }
        body.update(overrides)
        return {"body": json.dumps(body)}

    def test_only_admin_can_create(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = VIEWER
        with patch.object(th, "_get_authenticated_email", return_value=VIEWER["email"]):
            resp = ah.handle_create_engagement(self._event(), db)
        assert resp["statusCode"] == 403

    def test_rejects_missing_name(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_create_engagement(self._event(name=""), db)
        assert resp["statusCode"] == 400

    def test_rejects_no_cloud_accounts(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_create_engagement(self._event(cloud_account_ids=[]), db)
        assert resp["statusCode"] == 400

    def test_rejects_no_auditor_emails(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_create_engagement(self._event(auditor_emails=[]), db)
        assert resp["statusCode"] == 400

    def test_rejects_end_date_in_the_past(self):
        """Regression: the first real use on production returned a 500.
        The database does refuse this (CHECK end_date >= start_date in
        migration 007), but only after the insert, so the caller was told
        the server had broken rather than that their date was wrong. The
        date had been typed as dd/mm into a browser reading mm/dd, which
        silently turned 7 October into 10 July."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        gisteren = (date.today() - timedelta(days=1)).isoformat()
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_create_engagement(self._event(end_date=gisteren), db)
        assert resp["statusCode"] == 400
        assert "past" in json.loads(resp["body"])["error"]
        db.create_audit_engagement.assert_not_called()

    def test_rejects_unparseable_end_date(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_create_engagement(self._event(end_date="07/10/2026"), db)
        assert resp["statusCode"] == 400
        db.create_audit_engagement.assert_not_called()

    def test_accepts_end_date_of_today(self):
        """The constraint is end_date >= start_date, and start_date
        defaults to today — so today itself is a valid last day."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.list_organization_cloud_accounts.return_value = [ORG_ACCOUNT_1]
        db.create_audit_engagement.return_value = "nieuw-engagement-id"
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_create_engagement(
                self._event(end_date=date.today().isoformat(),
                            cloud_account_ids=[ORG_ACCOUNT_1["id"]]), db)
        assert resp["statusCode"] == 201

    def test_rejects_cloud_account_not_in_organization(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.list_organization_cloud_accounts.return_value = [ORG_ACCOUNT_1]
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_create_engagement(self._event(cloud_account_ids=["someone-elses-account"]), db)
        assert resp["statusCode"] == 404
        db.create_audit_engagement.assert_not_called()

    def test_successful_creation(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.list_organization_cloud_accounts.return_value = [ORG_ACCOUNT_1, ORG_ACCOUNT_2]
        db.create_audit_engagement.return_value = "e1"
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_create_engagement(self._event(), db)
        assert resp["statusCode"] == 201
        db.create_audit_engagement.assert_called_once_with(
            organization_id="org1", name="Q4 Audit", end_date="2026-12-31",
            created_by="u1", cloud_account_ids=["acct-1"], auditor_emails=["auditor@firm.com"],
        )


class TestHandleListEngagements:
    def test_only_admin_can_view(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = VIEWER
        with patch.object(th, "_get_authenticated_email", return_value=VIEWER["email"]):
            resp = ah.handle_list_engagements({}, db)
        assert resp["statusCode"] == 403


class TestAuditorSession:
    """The routing question — does this person have a running engagement? —
    asked without leaving a trace.

    Issue #266, acceptance criterion #5 is what makes these tests matter. The
    activity dashboard has to show logins, and it is only truthful if one
    visit produces one row. The frontend asks this question on every page
    load to decide where someone belongs; when it asked /auditor/scope for
    that, each visit was counted twice, because the portal itself asks the
    same route again once it opens."""

    def test_active_engagement_is_accepted(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_auditor_session({}, db)
        assert resp["statusCode"] == 200
        assert json.loads(resp["body"]) == {"has_engagement": True}

    def test_no_active_engagement_is_unauthorized(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = None
        with patch.object(ah, "_get_authenticated_email", return_value="nobody@firm.com"):
            resp = ah.handle_auditor_session({}, db)
        assert resp["statusCode"] == 401

    def test_logs_nothing(self):
        """The whole reason this route exists. If it ever starts recording
        something, one visit to the portal counts as two again."""
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            ah.handle_auditor_session({}, db)
        db.log_engagement_activity.assert_not_called()

    def test_reveals_nothing_about_the_organization(self):
        """Whoever asks has not been placed yet, so the answer stays a bare
        yes — no engagement name, no end date, no cloud accounts."""
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_auditor_session({}, db)
        assert set(json.loads(resp["body"])) == {"has_engagement"}
        db.list_engagement_scope.assert_not_called()


class TestGetAuditorRejectsClosedOrUnknown:
    """Issue #266, acceptance criterion #3's real mechanism."""

    def test_no_active_engagement_is_unauthorized(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = None
        with patch.object(ah, "_get_authenticated_email", return_value="nobody@firm.com"):
            resp = ah.handle_auditor_view_scope({}, db)
        assert resp["statusCode"] == 401

    def test_active_engagement_is_accepted(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        db.list_engagement_scope.return_value = [ORG_ACCOUNT_1]
        db.list_engagement_frameworks.return_value = ["iso27001"]
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_auditor_view_scope({}, db)
        assert resp["statusCode"] == 200
        body = json.loads(resp["body"])
        assert body["scope"] == [ORG_ACCOUNT_1]
        assert body["frameworks"] == ["iso27001"]   # #266: the auditor's framework choice comes along

    def test_active_engagement_logs_a_login(self):
        """Issue #266, acceptance criterion #5: the activity dashboard
        must show logins, not just downloads and evidence requests."""
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        db.list_engagement_scope.return_value = [ORG_ACCOUNT_1]
        db.list_engagement_frameworks.return_value = []
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            ah.handle_auditor_view_scope({}, db)
        db.log_engagement_activity.assert_called_once_with("e1", "auditor@firm.com", "login")

    def test_no_active_engagement_does_not_log_a_login(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = None
        with patch.object(ah, "_get_authenticated_email", return_value="nobody@firm.com"):
            ah.handle_auditor_view_scope({}, db)
        db.log_engagement_activity.assert_not_called()


class TestHandleRequestEvidence:
    def test_unauthorized_without_active_engagement(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = None
        with patch.object(ah, "_get_authenticated_email", return_value="nobody@firm.com"):
            resp = ah.handle_request_evidence({"body": json.dumps({"cloud_account_id": "acct-2"})}, db)
        assert resp["statusCode"] == 401

    def test_rejects_cloud_account_not_in_organization(self):
        """Without this, an auditor could request — and an admin could
        then unknowingly approve — access to an id that isn't a real
        account in this organization at all."""
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        db.list_organization_cloud_accounts.return_value = [ORG_ACCOUNT_1]
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_request_evidence({"body": json.dumps({"cloud_account_id": "not-a-real-account"})}, db)
        assert resp["statusCode"] == 404
        db.create_evidence_request.assert_not_called()

    def test_successful_request_logs_activity(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        db.list_organization_cloud_accounts.return_value = [ORG_ACCOUNT_1, ORG_ACCOUNT_2]
        db.create_evidence_request.return_value = "req-1"
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_request_evidence({"body": json.dumps({"cloud_account_id": "acct-2"})}, db)
        assert resp["statusCode"] == 201
        db.create_evidence_request.assert_called_once_with("e1", "auditor@firm.com", "acct-2")
        db.log_engagement_activity.assert_called_once_with(
            "e1", "auditor@firm.com", "evidence_requested", details={"cloud_account_id": "acct-2"},
        )


class TestHandleListEvidenceRequests:
    def test_only_admin_can_view(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = VIEWER
        with patch.object(th, "_get_authenticated_email", return_value=VIEWER["email"]):
            resp = ah.handle_list_evidence_requests({}, db, "e1")
        assert resp["statusCode"] == 403

    def test_rejects_engagement_from_another_organization(self):
        """The IDOR this guards against: list_evidence_requests itself
        has no organization scoping, so without this check an admin from
        org A could pass org B's engagement_id and read its requests."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = None
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_list_evidence_requests({}, db, "someone-elses-engagement")
        assert resp["statusCode"] == 404
        db.list_evidence_requests.assert_not_called()

    def test_successful_list(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = ACTIVE_ENGAGEMENT
        db.list_evidence_requests.return_value = [{"id": "req-1", "status": "pending"}]
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_list_evidence_requests({}, db, "e1")
        assert resp["statusCode"] == 200
        db.get_engagement.assert_called_once_with("e1", "org1")
        assert json.loads(resp["body"])["requests"] == [{"id": "req-1", "status": "pending"}]


class TestHandleResolveEvidenceRequest:
    def _event(self, approve=True):
        return {"body": json.dumps({"approve": approve})}

    def test_only_admin_can_resolve(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = VIEWER
        with patch.object(th, "_get_authenticated_email", return_value=VIEWER["email"]):
            resp = ah.handle_resolve_evidence_request(self._event(), db, "e1", "req-1")
        assert resp["statusCode"] == 403

    def test_rejects_engagement_from_another_organization(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = None
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_resolve_evidence_request(self._event(), db, "someone-elses-engagement", "req-1")
        assert resp["statusCode"] == 404
        db.resolve_evidence_request.assert_not_called()

    def test_not_found_returns_404(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = ACTIVE_ENGAGEMENT
        db.resolve_evidence_request.return_value = False
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_resolve_evidence_request(self._event(), db, "e1", "req-1")
        assert resp["statusCode"] == 404

    def test_successful_approval(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = ACTIVE_ENGAGEMENT
        db.resolve_evidence_request.return_value = True
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_resolve_evidence_request(self._event(approve=True), db, "e1", "req-1")
        assert resp["statusCode"] == 200
        db.resolve_evidence_request.assert_called_once_with("req-1", "e1", True)


class TestHandleDownloadEvidence:
    def test_unauthorized_without_active_engagement(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = None
        with patch.object(ah, "_get_authenticated_email", return_value="nobody@firm.com"):
            resp = ah.handle_download_evidence({}, db, "acct-1")
        assert resp["statusCode"] == 401

    def test_rejects_account_outside_scope(self):
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        db.is_cloud_account_in_engagement_scope.return_value = False
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_download_evidence({}, db, "acct-not-in-scope")
        assert resp["statusCode"] == 403
        db.log_engagement_activity.assert_not_called()

    def _download(self, db, evidence):
        import api.auditor_handler as ah
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        db.is_cloud_account_in_engagement_scope.return_value = True
        db.get_cloud_account_compliance.return_value = evidence
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            return ah.handle_download_evidence({}, db, "acct-1")

    def test_successful_download_logs_activity(self):
        db = MagicMock()
        resp = self._download(db, {"account_name": "Prod AWS", "compliance_score": {"score": 90}})
        assert resp["statusCode"] == 200
        details = db.log_engagement_activity.call_args.kwargs["details"]
        assert details["cloud_account_id"] == "acct-1"
        assert db.log_engagement_activity.call_args.args == (
            "e1", "auditor@firm.com", "evidence_downloaded",
        )

    def test_download_carries_a_digest_the_auditor_can_recompute(self):
        """Issue #269, acceptance criterion #5: the snapshot must be
        verifiable, not only retrievable. An auditor holding the file has
        to arrive at the same digest from the file alone, so the rule is
        fixed here rather than described: sorted keys, no whitespace,
        UTF-8, and the digest field left out of its own input."""
        db = MagicMock()
        evidence = {"account_name": "Prod AWS", "total_checks": 118, "passed": 107, "failed": 11}
        resp = self._download(db, evidence)

        body = json.loads(resp["body"])
        digest = body.pop("evidence_sha256")
        verwacht = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        assert digest == verwacht

    def test_the_log_records_the_same_digest_as_the_response(self):
        """Without this the digest proves nothing: the auditor's file can
        only be held against a record the auditor did not write."""
        db = MagicMock()
        resp = self._download(db, {"account_name": "Prod AWS", "failed": 11})
        uit_respons = json.loads(resp["body"])["evidence_sha256"]
        uit_log = db.log_engagement_activity.call_args.kwargs["details"]["evidence_sha256"]
        assert uit_log == uit_respons

    def test_a_different_snapshot_yields_a_different_digest(self):
        db_een, db_twee = MagicMock(), MagicMock()
        een = json.loads(self._download(db_een, {"failed": 11})["body"])["evidence_sha256"]
        twee = json.loads(self._download(db_twee, {"failed": 12})["body"])["evidence_sha256"]
        assert een != twee

    def test_no_snapshot_still_produces_a_digest(self):
        """get_cloud_account_compliance returns None when no scan has been
        recorded. That answer is evidence too — it says "nothing was
        measured" — so it is hashed like any other."""
        db = MagicMock()
        resp = self._download(db, None)
        assert resp["statusCode"] == 200
        assert len(json.loads(resp["body"])["evidence_sha256"]) == 64

    def test_nothing_is_logged_when_the_evidence_cannot_be_read(self):
        """A retrieval that failed on the way out must not stand in the
        log as though it had succeeded."""
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = ACTIVE_ENGAGEMENT
        db.is_cloud_account_in_engagement_scope.return_value = True
        db.get_cloud_account_compliance.side_effect = RuntimeError("database unreachable")
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            try:
                ah.handle_download_evidence({}, db, "acct-1")
            except RuntimeError:
                pass
        db.log_engagement_activity.assert_not_called()

    def test_download_stops_working_once_engagement_is_closed(self):
        """The literal proof of AC3: no separate revocation action was
        ever taken — the engagement's own end_date passing is enough."""
        import api.auditor_handler as ah
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = None  # end_date has passed
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_download_evidence({}, db, "acct-1")
        assert resp["statusCode"] == 401
        db.is_cloud_account_in_engagement_scope.assert_not_called()


class TestHandleViewEngagementActivity:
    def test_only_admin_can_view(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = VIEWER
        with patch.object(th, "_get_authenticated_email", return_value=VIEWER["email"]):
            resp = ah.handle_view_engagement_activity({}, db, "e1")
        assert resp["statusCode"] == 403

    def test_rejects_engagement_from_another_organization(self):
        """Without this, get_engagement_activity's lack of organization
        scoping would let an admin from a different organization read
        another organization's full login/download/request history."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = None
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_view_engagement_activity({}, db, "someone-elses-engagement")
        assert resp["statusCode"] == 404
        db.get_engagement_activity.assert_not_called()

    def test_admin_gets_the_engagements_entries(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = ACTIVE_ENGAGEMENT
        db.get_engagement_activity.return_value = [
            {"auditor_email": "auditor@firm.com", "action": "evidence_downloaded",
             "details": {"cloud_account_id": "acct-1"}, "created_at": "2026-01-01T00:00:00"},
        ]
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_view_engagement_activity({}, db, "e1")
        assert resp["statusCode"] == 200
        assert len(json.loads(resp["body"])["entries"]) == 1
        db.get_engagement_activity.assert_called_once_with("e1")


class TestLambdaHandlerRouting:
    def _event(self, method, path, path_params=None, body=None):
        return {
            "requestContext": {"http": {"method": method}},
            "rawPath": path,
            "pathParameters": path_params or {},
            "body": json.dumps(body) if body is not None else None,
        }

    def test_unknown_route_is_404(self):
        import api.auditor_handler as ah
        with patch.object(ah, "Database") as MockDatabase:
            MockDatabase.return_value.get_user_by_email.return_value = ADMIN
            resp = ah.lambda_handler(self._event("GET", "/nonsense"), None)
        assert resp["statusCode"] == 404

    def test_missing_auth_header_is_401_not_a_crash(self):
        """No Authorization header -> _get_authenticated_email's real
        implementation returns None (short-circuits before ever touching
        boto3/Cognito) -> 401, not a 500."""
        import api.auditor_handler as ah
        with patch.object(ah, "Database") as MockDatabase:
            MockDatabase.return_value.get_user_by_email.return_value = ADMIN
            resp = ah.lambda_handler(self._event("GET", "/auditors/engagements"), None)
        assert resp["statusCode"] == 401

    def test_auditor_scope_route_dispatches_correctly(self):
        """Not a 404 confirms it hit handle_auditor_view_scope, not the
        catch-all — the 401 comes from the same real auth check as every
        other route, not from a routing mistake."""
        import api.auditor_handler as ah
        with patch.object(ah, "Database") as MockDatabase:
            MockDatabase.return_value.get_user_by_email.return_value = ADMIN
            resp = ah.lambda_handler(self._event("GET", "/auditor/scope"), None)
        assert resp["statusCode"] == 401

    def test_auditor_session_route_dispatches_correctly(self):
        import api.auditor_handler as ah
        with patch.object(ah, "Database") as MockDatabase:
            MockDatabase.return_value.get_user_by_email.return_value = ADMIN
            resp = ah.lambda_handler(self._event("GET", "/auditor/session"), None)
        assert resp["statusCode"] == 401

    def test_download_evidence_route_dispatches_with_path_param(self):
        import api.auditor_handler as ah
        with patch.object(ah, "Database") as MockDatabase:
            MockDatabase.return_value.get_user_by_email.return_value = ADMIN
            resp = ah.lambda_handler(
                self._event("GET", "/auditor/evidence/acct-1", path_params={"cloud_account_id": "acct-1"}), None,
            )
        assert resp["statusCode"] == 401

    def test_unhandled_error_does_not_leak_exception_details(self):
        """Same regression test as team_handler's — an unhandled
        exception must not return its raw message to the caller."""
        import api.auditor_handler as ah
        with patch.object(ah, "Database", side_effect=RuntimeError("password=hunter2 host=internal-db.local")):
            resp = ah.lambda_handler(self._event("GET", "/auditors/engagements"), None)
        assert resp["statusCode"] == 500
        assert "hunter2" not in resp["body"]
        assert json.loads(resp["body"]) == {"error": "internal server error"}


class TestHandleCloseEngagement:
    """
    Issue #266 — ending an engagement before its agreed end date.

    Criterion 3 covers access expiring on the end date, and that was built.
    This is the other direction and it was missing: an engagement could be
    created but never closed, so adding the wrong auditor, or an audit that
    stopped early, could not be undone without going into the database.
    """

    def _event(self, method="DELETE"):
        return {
            "requestContext": {"http": {"method": method}},
            "rawPath": "/auditors/engagements/e1",
            "pathParameters": {"engagement_id": "e1"},
            "body": None,
        }

    def test_only_admin_can_close(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = VIEWER
        with patch.object(th, "_get_authenticated_email", return_value=VIEWER["email"]):
            resp = ah.handle_close_engagement(self._event(), db, "e1")
        assert resp["statusCode"] == 403
        db.close_engagement.assert_not_called()

    def test_cannot_close_another_organizations_engagement(self):
        """The ownership check runs before anything else, so a guessed id
        from another company cannot be used to end their audit."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = None
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_close_engagement(self._event(), db, "someone-elses-engagement")
        assert resp["statusCode"] == 404
        db.close_engagement.assert_not_called()

    def test_closing_an_already_closed_engagement_is_rejected(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = {"id": "e1", "name": "Q4 Audit", "end_date": "2026-12-31"}
        db.close_engagement.return_value = False
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_close_engagement(self._event(), db, "e1")
        assert resp["statusCode"] == 409

    def test_closing_succeeds_and_is_recorded(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = {"id": "e1", "name": "Q4 Audit", "end_date": "2026-12-31"}
        db.close_engagement.return_value = True
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_close_engagement(self._event(), db, "e1")

        assert resp["statusCode"] == 200
        assert json.loads(resp["body"])["closed"] is True
        db.close_engagement.assert_called_once_with("e1", ADMIN["organization_id"])

        # Recorded in the organization's own audit log, not the engagement
        # activity log: that one tracks what auditors did, and this is an
        # administrator's decision.
        db.log_audit_event.assert_called_once()
        assert db.log_audit_event.call_args.kwargs["action"] == "engagement_closed"

    def test_delete_route_dispatches_to_close(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = {"id": "e1", "name": "Q4 Audit", "end_date": "2026-12-31"}
        db.close_engagement.return_value = True
        with patch.object(ah, "Database", return_value=db), \
             patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.lambda_handler(self._event(), None)
        assert resp["statusCode"] == 200

    def test_cannot_close_an_already_expired_engagement(self):
        """Recording an expired engagement as "ended early" would put a
        decision in the audit trail that nobody made — the whole point of
        separating the two is that they are different events."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        gisteren = (date.today() - timedelta(days=1)).isoformat()
        db.get_engagement.return_value = {"id": "e1", "name": "Old Audit", "end_date": gisteren}
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_close_engagement(self._event(), db, "e1")
        assert resp["statusCode"] == 409
        assert "expired" in json.loads(resp["body"])["error"]
        db.close_engagement.assert_not_called()

    def test_an_engagement_ending_today_can_still_be_closed(self):
        """Access runs to the end of the end date, so today is still a day
        on which ending it early means something."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_user_by_email.return_value = ADMIN
        db.get_engagement.return_value = {"id": "e1", "name": "Ends today", "end_date": date.today().isoformat()}
        db.close_engagement.return_value = True
        with patch.object(th, "_get_authenticated_email", return_value=ADMIN["email"]):
            resp = ah.handle_close_engagement(self._event(), db, "e1")
        assert resp["statusCode"] == 200


class TestAuditorViewsAuditLog:
    """
    Issue #265, criterion 6 — the auditor-facing half, which could not be
    built at the time because the auditor role did not exist yet.

    This is the one thing an auditor can reach that is not scoped to the
    cloud accounts in their engagement: a record of access governance
    cannot be scoped to a cloud account, because access is not held per
    account. The engagement is taken as the organization's consent.
    """

    def _event(self):
        return {
            "requestContext": {"http": {"method": "GET"}},
            "rawPath": "/auditor/audit-log",
            "pathParameters": {},
            "body": None,
        }

    def test_an_auditor_without_an_engagement_gets_nothing(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = None
        with patch.object(ah, "_get_authenticated_email", return_value="stranger@firm.com"):
            resp = ah.handle_auditor_view_audit_log(self._event(), db)
        assert resp["statusCode"] == 401
        db.get_audit_log.assert_not_called()

    def test_the_log_comes_from_the_engagement_s_organization(self):
        """Not from anywhere the caller might name: the organization is
        taken from the engagement, which is resolved from their email."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = {
            "id": "e1", "organization_id": "org-being-audited", "name": "Q4", "end_date": "2026-12-31",
        }
        db.get_audit_log.return_value = [{"action": "role_changed", "created_at": "2026-10-01"}]
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_auditor_view_audit_log(self._event(), db)

        assert resp["statusCode"] == 200
        assert len(json.loads(resp["body"])["entries"]) == 1
        db.get_audit_log.assert_called_once_with("org-being-audited")

    def test_reading_the_log_is_recorded(self):
        """Criterion 4 — every auditor action lands in the activity log,
        and reading a record of who did what is itself such an action."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = {
            "id": "e1", "organization_id": "org1", "name": "Q4", "end_date": "2026-12-31",
        }
        db.get_audit_log.return_value = []
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            ah.handle_auditor_view_audit_log(self._event(), db)
        db.log_engagement_activity.assert_called_once_with("e1", "auditor@firm.com", "audit_log_viewed")

    def test_a_closed_or_expired_engagement_closes_this_route_too(self):
        """Access is computed per request, so this needs no separate check:
        get_active_engagement_for_auditor already excludes both."""
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = None
        with patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.handle_auditor_view_audit_log(self._event(), db)
        assert resp["statusCode"] == 401

    def test_route_dispatches(self):
        import api.auditor_handler as ah
        import api.team_handler as th
        db = MagicMock()
        db.get_active_engagement_for_auditor.return_value = {
            "id": "e1", "organization_id": "org1", "name": "Q4", "end_date": "2026-12-31",
        }
        db.get_audit_log.return_value = []
        with patch.object(ah, "Database", return_value=db), \
             patch.object(ah, "_get_authenticated_email", return_value="auditor@firm.com"):
            resp = ah.lambda_handler(self._event(), None)
        assert resp["statusCode"] == 200
