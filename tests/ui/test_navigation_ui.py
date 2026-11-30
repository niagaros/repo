"""The shared sidebar menu (frontend/public/nav.js) in a real browser: structure from GitHub issues #307 and #308 and
Stefan's notes of 25 Nov 2026, items that are not built yet, security-path items per role, and the name check."""
import pytest

from ui_support import ACCOUNT, CORS

pytestmark = [pytest.mark.flow("E2E-NAV-001"), pytest.mark.severity("P2")]


def _access(page, allowed):
    page.route("**/default/security-agents?view=access*",
               lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json",
                                   body='{"security_paths": %s}' % ("true" if allowed else "false")))


def _labels(page, selector):
    return [t.strip() for t in page.locator(selector).all_inner_texts()]


def _open(page, site, path="iso27001.html", allowed=True):
    _access(page, allowed)
    page.route("**/default/get-dashboard-data**", lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json",
                                                                         body='{"accounts": [], "findings": []}'))
    page.goto(f"{site}/{path}?account_id={ACCOUNT}")
    page.wait_for_selector("#sb .sb-nav .ni-item")


def test_menu_structure_follows_the_issues(page, site):
    _open(page, site)
    top = _labels(page, "#sb .sb-nav > .ni-item .nt")
    assert top.index("AI Inventory") == top.index("Inventory") + 1, "AI Inventory sits directly below Inventory"
    assert "Integrations" not in top and "Marketplace" in top, "Integrations and Marketplace are one item: Marketplace"
    for name in ("Compliance", "Risk Management", "Zero Critical Issues", "Cloud Cost", "Cloud Entitlements", "Alerts"):
        assert name in top, name
    # Compliance: frameworks, Customer Trust (#307) and Audit.
    comp = page.locator("#drop-items").inner_text().lower()   # section headings are upper-cased by CSS
    for part in ("Frameworks", "ISO 27001:2022", "Custom Frameworks", "Customer Trust", "Trust Center", "Questionnaires",
                 "Customer Commitments", "Knowledge Center", "Audit Management"):
        assert part.lower() in comp, part
    # Risk Management (#308): the built page is clickable, the rest is marked Soon.
    risk = page.locator("#risk-items")
    assert "Third-Party Risk" in risk.inner_text()
    for part in ("Enterprise Risk Management", "Risk Register", "Monitoring", "Risk Mitigation Planning", "Risk Reporting"):
        item = risk.locator(".di", has_text=part)
        assert item.count() == 1 and item.get_attribute("aria-disabled") == "true", part
    assert not page.errors


def test_current_framework_is_open_and_marked(page, site):
    _open(page, site)
    assert "open" in page.locator("#drop-items").get_attribute("class")
    assert page.locator("#drop-items .di.on").inner_text().strip() == "ISO 27001:2022"
    assert "open" not in (page.locator("#risk-items").get_attribute("class") or "")


def test_soon_items_do_not_navigate_and_groups_toggle(page, site):
    _open(page, site)
    page.click("#ni-risk")
    assert "open" in page.locator("#risk-items").get_attribute("class")
    url = page.url
    page.locator("#risk-items .di", has_text="Risk Register").click()
    page.wait_for_timeout(200)
    assert page.url == url, "an item that is not built yet must not lead anywhere"
    page.click("#ni-risk")
    assert "open" not in page.locator("#risk-items").get_attribute("class")


def test_links_keep_the_account(page, site):
    _open(page, site)
    page.locator("#sb .ni-item", has_text="Marketplace").click()
    page.wait_for_url("**/marketplace.html?account_id=*")
    assert ACCOUNT in page.url


def test_dashboard_views_link_back_with_account_and_view(page, site):
    _open(page, site)
    page.click("#ni-issues")
    page.wait_for_url("**/niagaros-dashboard.html?account_id=*#issues")


@pytest.mark.flow("E2E-PERM-003")
def test_security_path_items_follow_the_role(page, site):
    _open(page, site, allowed=False)
    page.wait_for_timeout(300)
    assert page.locator('#sb [data-security]').count() == 2
    assert all(page.locator('#sb [data-security]').nth(i).is_hidden() for i in range(2)), "hidden without the Security role"


@pytest.mark.flow("E2E-PERM-003")
def test_security_path_items_are_shown_to_the_security_role(page, site):
    _open(page, site, allowed=True)
    page.wait_for_function("document.querySelectorAll('#sb [data-security]:not([hidden])').length === 2")
    top = _labels(page, "#sb .sb-nav > .ni-item:not([hidden]) .nt")
    assert "Security Agents" in top and "Security Graph" in top


@pytest.mark.flow("E2E-PEOPLE-001")
def test_someone_without_a_name_is_sent_to_the_start_page(page, site):
    page.add_init_script("localStorage.setItem('niagaros_token', 'test-token')")
    page.route("**/default/profile", lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json",
                                                         body='{"name_required": true}'))
    _access(page, True)
    page.goto(f"{site}/iso27001.html?account_id={ACCOUNT}")
    page.wait_for_url(f"{site}/")


@pytest.mark.flow("E2E-PEOPLE-001")
def test_a_failing_profile_service_never_blocks_a_page(page, site):
    page.add_init_script("localStorage.setItem('niagaros_token', 'test-token')")
    page.route("**/default/profile", lambda r: r.fulfill(status=503, headers=CORS, content_type="application/json", body="{}"))
    _open(page, site)
    page.wait_for_timeout(500)
    assert page.url.endswith(f"iso27001.html?account_id={ACCOUNT}")


@pytest.mark.parametrize("path", ["niagaros-dashboard.html", "tprm.html", "trust_center.html", "custom_frameworks.html",
                                  "notification_settings.html", "calculators.html"])
def test_every_page_gets_the_same_menu(page, site, path):
    _open(page, site, path)
    top = _labels(page, "#sb .sb-nav > .ni-item .nt")
    assert top[:3] == ["Dashboard", "Inventory", "AI Inventory"], path
    assert "Marketplace" in top and "Risk Management" in top, path


@pytest.mark.flow("E2E-PERM-003")
def test_switching_account_rechecks_security_access_and_ignores_stale_answers(page, site):
    """Codex review: the check ran once. Now it follows the selected account, and a late answer for the previous
    account must not decide what is shown for the new one."""
    other = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

    def access(route):
        allowed = other in route.request.url
        route.fulfill(status=200, headers=CORS, content_type="application/json",
                      body='{"security_paths": %s}' % ("true" if allowed else "false"))
    page.route("**/default/security-agents?view=access*", access)
    page.route("**/default/get-dashboard-data**", lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json",
                                                                         body='{"accounts": [], "findings": []}'))
    page.goto(f"{site}/iso27001.html?account_id={ACCOUNT}")
    page.wait_for_selector("#sb .sb-nav .ni-item")
    page.wait_for_timeout(400)
    assert page.locator('#sb [data-security]:not([hidden])').count() == 0
    page.evaluate(f"currentAccountId = '{other}'")
    page.wait_for_function("document.querySelectorAll('#sb [data-security]:not([hidden])').length === 2", timeout=5000)


def test_dashboard_counter_exists_before_the_dashboard_scripts_run(page, site):
    """Codex review: with a deferred menu the dashboard could render before nav-count existed and stop with an error."""
    page.add_init_script("""document.addEventListener('readystatechange', () => {
        if (document.readyState === 'interactive') window.__navCountAtParse = !!document.getElementById('nav-count');
    });""")
    _open(page, site, "niagaros-dashboard.html")
    assert page.evaluate("window.__navCountAtParse") is True
    assert not [e for e in page.errors if "nav-count" in e or "textContent" in e], page.errors
