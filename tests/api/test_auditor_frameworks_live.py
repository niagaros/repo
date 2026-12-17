"""Issue #266, framework-specific audits, against the deployed API: an admin engages an external auditor (test user B,
not a member of tenant A) for tenant A; the auditor chooses ISO 27001 and sees only that framework, read-only, for the
account in scope. Another framework, the full dashboard and an account outside the scope stay closed, and once the
engagement is ended nothing opens any more. Writes only to test tenant A; the engagement is ended in a finalizer."""
from datetime import date, timedelta

import pytest

from conftest import ACCOUNT_B_ID, ACCOUNT_ID, TEST_PREFIX, USER_B

pytestmark = [pytest.mark.live, pytest.mark.needs_token, pytest.mark.flow("E2E-AUD-003"), pytest.mark.severity("P1")]
JSON = {"Content-Type": "application/json"}


def test_auditor_sees_only_the_chosen_framework(api, api_b, anon, cleanup, step):
    with step("without a sign-in the framework routes refuse"):
        assert anon.get("auditor/frameworks")[0] == 401
        assert anon.post("auditor/frameworks", {"frameworks": ["iso27001"]}, headers=JSON)[0] == 401

    with step("the admin of tenant A engages test user B as external auditor for tenant A's account"):
        s, b, _ = api.post("auditors/engagements", {
            "name": f"{TEST_PREFIX} framework audit", "end_date": (date.today() + timedelta(days=1)).isoformat(),
            "cloud_account_ids": [ACCOUNT_ID], "auditor_emails": [USER_B]}, headers=JSON)
        assert s == 201, (s, b)
        eid = b["engagement_id"]
        cleanup(lambda: api.delete(f"auditors/engagements/{eid}"))

    with step("before choosing, no framework page opens"):
        s, b, _ = api_b.get("get-dashboard-data", params={"account_id": ACCOUNT_ID, "auditor_framework": "iso27001"})
        assert s == 403, (s, b)

    with step("the auditor chooses ISO 27001; an unknown framework is refused"):
        s, b, _ = api_b.get("auditor/frameworks")
        assert s == 200 and len([i for g in b["catalog"] for i in g["items"]]) == 28
        assert api_b.post("auditor/frameworks", {"frameworks": ["everything"]}, headers=JSON)[0] == 400
        s, b, _ = api_b.post("auditor/frameworks", {"frameworks": ["iso27001"]}, headers=JSON)
        assert s == 200 and b["selected"] == ["iso27001"], (s, b)

    with step("ISO 27001 opens, read-only, with ISO 27001 findings only"):
        s, b, _ = api_b.get("get-dashboard-data", params={"account_id": ACCOUNT_ID, "auditor_framework": "iso27001"})
        assert s == 200, (s, b)
        assert b["auditor"]["read_only"] is True and b["auditor"]["framework"] == "iso27001"
        assert {f["framework"] for f in b["findings"]} <= {"ISO 27001:2022"}
        assert [a["id"] for a in b["accounts"]] == [ACCOUNT_ID]
        assert b["dr_test_results"] == [] and "cross_compliance" not in b

    with step("everything else stays closed: another framework, the full dashboard, an account outside the scope"):
        assert api_b.get("get-dashboard-data", params={"account_id": ACCOUNT_ID, "auditor_framework": "soc2"})[0] == 403
        assert api_b.get("get-dashboard-data", params={"account_id": ACCOUNT_ID})[0] == 403
        s, b, _ = api_b.get("get-dashboard-data", params={"account_id": ACCOUNT_B_ID, "auditor_framework": "iso27001"})
        assert s == 200 and "auditor" not in b, "B's own account is B's normal dashboard, not an audit view"

    with step("the admin sees the choice and every opened page in the activity log"):
        s, b, _ = api.get("auditors/engagements")
        row = next(e for e in b["engagements"] if e["id"] == eid)
        assert row["frameworks"] == ["iso27001"]
        s, b, _ = api.get(f"auditors/engagements/{eid}/activity")
        actions = [e["action"] for e in b["entries"]]
        assert "frameworks_selected" in actions and "framework_viewed" in actions, actions

    with step("once the engagement is ended, nothing opens any more"):
        assert api.delete(f"auditors/engagements/{eid}")[0] == 200
        assert api_b.get("get-dashboard-data", params={"account_id": ACCOUNT_ID, "auditor_framework": "iso27001"})[0] == 403
        assert api_b.get("auditor/frameworks")[0] == 401
