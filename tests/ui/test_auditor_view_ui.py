"""Issue #266, framework-specific audits, in a real browser: an external auditor sees the same menu as everyone else,
but only the frameworks they chose open. Everything else (Dashboard, Issues, CIEM, restore tests/RTO, Platform, ...)
is shown locked and cannot be clicked, and a banner says the view is read-only. The API enforces the same rule
(backend/tests/test_auditor_frameworks_store_and_api.py); these tests cover the interface."""
import json

import pytest

from ui_support import ACCOUNT, CORS

pytestmark = [pytest.mark.flow("E2E-AUD-003"), pytest.mark.severity("P1")]

AUDITOR_STATE = {"engagement": "ISO audit 2026", "access_ends": "2026-12-31", "frameworks": ["iso27001", "soc2"]}


def _auditor(page, state=AUDITOR_STATE):
    page.add_init_script("localStorage.setItem('niagaros_auditor', %s);" % json.dumps(json.dumps(state)))


def _api(page, seen):
    page.route("**/*.amazonaws.com/default/**", lambda r: (seen.append(r.request.url),
               r.fulfill(status=200, headers=CORS, content_type="application/json", body="{}"))[1])

    def dash(route):
        seen.append(route.request.url)
        route.fulfill(status=200, headers=CORS, content_type="application/json", body=json.dumps({
            "accounts": [{"id": ACCOUNT, "name": "prod"}], "account_name": "prod", "last_scan_at": "2026-12-16 10:00",
            "findings": [{"check_id": "A.8.5", "service": "ISO27001", "severity": "HIGH", "result": "FAIL",
                          "title": "MFA", "framework": "ISO 27001:2022", "details": ""}],
            "auditor": {"read_only": True, "framework": "iso27001"}}))
    page.route("**/default/get-dashboard-data**", dash)


def _open(page, site, path="iso27001.html", state=AUDITOR_STATE):
    seen = []
    _auditor(page, state)
    _api(page, seen)
    page.goto(f"{site}/{path}?account_id={ACCOUNT}")
    return seen


def test_only_the_chosen_frameworks_open_and_the_rest_is_locked(page, site):
    _open(page, site)
    page.wait_for_selector("#nx-audit-bar")
    nav = page.locator("#sb .sb-nav")
    open_pages = [nav.locator("[data-page]").nth(i).get_attribute("data-page") for i in range(nav.locator("[data-page]").count())]
    assert sorted(open_pages) == ["/auditor", "iso27001.html", "soc2.html"], open_pages
    assert nav.locator("[data-view]").count() == 0, "no dashboard view is reachable"
    locked = [t.strip() for t in nav.locator(".nx-lock").all_inner_texts()]
    for name in ("Dashboard", "Inventory", "Issues", "Cloud Entitlements (CIEM)", "GDPR", "Cross-Compliance Heatmap",
                 "Trust Center", "Third-Party Risk", "Cloud Cost", "Marketplace", "Team & roles"):
        assert any(name in t for t in locked), f"{name} is shown, but locked"
    assert nav.locator(".nx-lock[aria-disabled='true']").count() == len(locked)
    # The groups still roll out, so the auditor sees what exists; only the items stay shut.
    assert "open" in page.locator("#drop-items").get_attribute("class")
    # Codex review: the bar sits on top of the content column, not as an extra column beside the sidebar.
    assert page.evaluate("document.getElementById('nx-audit-bar').parentElement.classList.contains('main')")
    box, main = page.locator("#nx-audit-bar").bounding_box(), page.locator(".main").bounding_box()
    assert box["height"] < 80 and abs(box["width"] - main["width"]) < 2 and box["y"] <= main["y"] + 1
    bar = page.locator("#nx-audit-bar").inner_text()
    assert "AUDITOR VIEW" in bar and "Read-only" in bar and "ISO audit 2026" in bar and "2 frameworks" in bar


def test_a_locked_item_does_nothing_when_clicked(page, site):
    _open(page, site)
    page.wait_for_selector("#nx-audit-bar")
    page.click("#ni-cloud")
    page.locator("#cloud-items .nx-lock[title^=\"Issues \"]").click()
    page.wait_for_timeout(300)
    assert page.url.split("?")[0].endswith("/iso27001.html")
    assert page.locator("#nx-audit-toast").inner_text() == "Locked: Issues is not part of your audit."
    page.locator("#sb .sb-nav .nx-lock", has_text="Dashboard").click()
    page.wait_for_timeout(300)
    assert page.url.split("?")[0].endswith("/iso27001.html")


def test_a_chosen_framework_opens_with_the_account(page, site):
    _open(page, site)
    page.wait_for_selector("#nx-audit-bar")
    page.locator('#sb [data-page="soc2.html"]').click()
    page.wait_for_url("**/soc2.html?account_id=*")


def test_links_on_the_page_that_lead_out_of_the_audit_are_stopped(page, site):
    _open(page, site)
    page.wait_for_selector("#nx-audit-bar")
    page.evaluate("""() => {
        const a = document.createElement('a'); a.id = 'out'; a.href = 'niagaros-dashboard.html'; a.textContent = 'x';
        const b = document.createElement('button'); b.id = 'dash'; b.setAttribute('onclick', "dashTo('issues')"); b.textContent = 'y';
        const c = document.createElement('a'); c.id = 'in'; c.href = 'soc2.html'; c.textContent = 'z';
        document.querySelector('.main').append(a, b, c);
    }""")
    page.click("#out")
    page.click("#dash")
    page.wait_for_timeout(300)
    assert page.url.split("?")[0].endswith("/iso27001.html")
    assert "not part of your audit" in page.locator("#nx-audit-toast").inner_text()
    page.click("#in")
    page.wait_for_url("**/soc2.html")


def test_the_page_asks_the_api_for_its_own_framework_only(page, site):
    seen = _open(page, site)
    page.wait_for_selector("#nx-audit-bar")
    page.wait_for_timeout(500)
    dash = [u for u in seen if "get-dashboard-data" in u]
    assert dash and all("auditor_framework=iso27001" in u for u in dash), dash
    others = [u for u in seen if "get-dashboard-data" not in u]
    assert not [u for u in others if "/notifications" in u or "/ai-agent" in u or "security-agents" in u or "/profile" in u], others


def test_a_page_outside_the_audit_sends_the_auditor_back_to_the_portal(page, site):
    page.route("**/auditor", lambda r: r.fulfill(status=200, content_type="text/html", body="<h1>portal</h1>"))
    _open(page, site, path="gdpr.html")
    page.wait_for_url("**/auditor")
    _open(page, site, path="niagaros-dashboard.html")
    page.wait_for_url("**/auditor")


def test_without_auditor_mode_nothing_is_locked(page, site):
    seen = []
    _api(page, seen)
    page.goto(f"{site}/iso27001.html?account_id={ACCOUNT}")
    page.wait_for_selector("#sb .sb-nav .ni-item")
    assert page.locator("#nx-audit-bar").count() == 0 and page.locator(".nx-lock").count() == 0
    page.wait_for_timeout(300)
    assert not [u for u in seen if "auditor_framework" in u]


def test_auditor_view_on_a_phone(page, site):
    page.set_viewport_size({"width": 390, "height": 844})
    _open(page, site)
    page.wait_for_selector("#nx-audit-bar")
    assert page.locator("#nx-audit-bar a", has_text="Auditor portal").is_visible()
    assert not page.errors


def test_a_page_the_audit_no_longer_covers_goes_back_to_the_portal(page, site):
    """Codex review: a 403 (framework removed meanwhile, engagement ended) must not render as a 0% score."""
    _auditor(page)
    page.route("**/*.amazonaws.com/default/**", lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json", body="{}"))
    page.route("**/default/get-dashboard-data**", lambda r: r.fulfill(
        status=403, headers=CORS, content_type="application/json",
        body='{"error": "This page is not part of your audit.", "code": "auditor_framework_not_selected"}'))
    page.route("**/auditor", lambda r: r.fulfill(status=200, content_type="text/html", body="<h1>portal</h1>"))
    page.goto(f"{site}/iso27001.html?account_id={ACCOUNT}")
    page.wait_for_url("**/auditor")
