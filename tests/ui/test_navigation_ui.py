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


def test_menu_is_a_few_named_groups(page, site):
    """Stefan, 1 Dec: the flat list was not clear. Only the Dashboard stands alone; everything else is in a named
    group that rolls out when you open it."""
    _open(page, site)
    top = _labels(page, "#sb .sb-nav > .ni-item .nt")
    assert top == ["Dashboard", "Cloud Security", "Compliance", "Risk Management", "Cost & Reporting", "Platform"]
    cloud = _labels(page, "#cloud-items > .di .nx-t")
    assert cloud.index("AI Inventory") == cloud.index("Inventory") + 1, "AI Inventory sits directly below Inventory"
    for name in ("Issues", "Zero Critical Issues", "Cloud Entitlements", "Policies"):
        assert name in cloud, name
    platform = _labels(page, "#plat-items > .di .nx-t")
    assert "Marketplace" in platform and "Integrations" not in platform, "Integrations and Marketplace are one item"
    assert "Alerts" in platform and "Enterprise & Security role" in platform
    assert "Team & roles" in platform, "roles are easy to find: Team (admin/security/compliance/viewer) and Enterprise"
    assert page.locator('#plat-items [data-page="/settings/team"]').count() == 1
    assert {"Cloud Cost", "Calculators", "Reports", "Projects"} <= set(_labels(page, "#cost-items > .di .nx-t"))
    # Compliance (#307): Frameworks and Customer Trust are groups of their own inside Compliance.
    comp = _labels(page, "#drop-items > .di .nx-t")
    assert comp == ["Frameworks", "Customer Trust", "Audit Management"]
    assert "ISO 27001:2022" in _labels(page, "#sub-fw-items .nx-t") and "Custom Frameworks" in _labels(page, "#sub-fw-items .nx-t")
    trust = _labels(page, "#sub-trust-items .nx-t")
    for part in ("Overview", "Trust Center", "Questionnaires", "Customer Commitments", "Accounts", "Knowledge Center", "Settings"):
        assert part in trust, part
    # Risk Management (#308): the built page is clickable, the rest is marked Soon.
    risk = page.locator("#risk-items")
    assert "Third-Party Risk" in risk.inner_text()
    for part in ("Enterprise Risk Management", "Risk Register", "Monitoring", "Risk Mitigation Planning", "Risk Reporting"):
        item = risk.locator(".di", has_text=part)
        assert item.count() == 1 and item.get_attribute("aria-disabled") == "true", part
    assert not page.errors


def test_only_the_group_of_the_current_page_is_open(page, site):
    _open(page, site)
    assert "open" in page.locator("#drop-items").get_attribute("class")
    assert "open" in page.locator("#sub-fw-items").get_attribute("class"), "the framework list opens on a framework page"
    assert "open" not in page.locator("#sub-trust-items").get_attribute("class")
    assert page.locator("#sub-fw-items .di.on .nx-t").inner_text().strip() == "ISO 27001:2022"
    for closed in ("#cloud-items", "#risk-items", "#cost-items", "#plat-items"):
        assert "open" not in (page.locator(closed).get_attribute("class") or ""), closed


def test_a_group_rolls_out_and_stays_open_on_the_next_page(page, site):
    _open(page, site)
    page.click("#ni-plat")
    assert page.locator("#plat-items .di", has_text="Marketplace").is_visible()
    page.locator("#sub-trust-items").evaluate("n => n")  # exists
    page.click('[data-key="sub-trust"]')
    assert "open" in page.locator("#sub-trust-items").get_attribute("class")
    page.goto(page.url)
    page.wait_for_selector("#sb .sb-nav .ni-item")
    assert "open" in page.locator("#plat-items").get_attribute("class"), "a group you opened stays open"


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
    page.click("#ni-plat")
    page.locator("#plat-items .di", has_text="Marketplace").click()
    page.wait_for_url("**/marketplace.html?account_id=*")
    assert ACCOUNT in page.url


def test_dashboard_views_link_back_with_account_and_view(page, site):
    _open(page, site)
    page.click("#ni-cloud")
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
    shown = _labels(page, "#cloud-items > .di:not([hidden]) .nx-t")
    assert "Security Agents" in shown and "Security Graph" in shown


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
    assert top == ["Dashboard", "Cloud Security", "Compliance", "Risk Management", "Cost & Reporting", "Platform"], path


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


def test_closed_groups_are_not_reachable_with_tab(page, site):
    """Codex review: a closed group must not hold invisible keyboard stops."""
    _open(page, site)
    assert page.locator("#plat-items").get_attribute("inert") is not None
    assert page.locator("#drop-items").get_attribute("inert") is None, "the open group of the current page is usable"
    page.click("#ni-plat")
    assert page.locator("#plat-items").get_attribute("inert") is None
    page.click("#ni-plat")
    assert page.locator("#plat-items").get_attribute("inert") is not None


def test_a_group_in_the_collapsed_sidebar_expands_it(page, site):
    """Codex review: with the icon-only sidebar the items of a group were unreachable."""
    _open(page, site)
    page.evaluate("document.getElementById('sb').classList.add('col')")
    page.click("#ni-cloud")
    assert "col" not in (page.locator("#sb").get_attribute("class") or "")
    assert page.locator("#ni-inv").is_visible()


def test_selecting_a_view_marks_one_item_and_opens_its_group(page, site):
    """Codex review: dashboard cards and Back call show() directly; exactly one item stays selected."""
    _open(page, site)
    page.evaluate("NiagarosNav.select(document.getElementById('ni-inv'))")
    page.evaluate("NiagarosNav.select(document.getElementById('ni-issues'))")
    assert page.locator("#sb .di.on").count() == 1
    assert page.locator("#sb .di.on .nx-t").inner_text().strip() == "Issues"
    assert "open" in page.locator("#cloud-items").get_attribute("class")
    assert "on" in page.locator("#ni-cloud").get_attribute("class")
