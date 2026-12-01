"""The shared sidebar menu (frontend/public/nav.js) in a real browser: structure from GitHub issues #307 and #308 and
Stefan's notes of 25 Nov 2026, items that are not built yet, security-path items per role, and the name check."""
from pathlib import Path

import pytest

from ui_support import ACCOUNT, CORS

pytestmark = [pytest.mark.flow("E2E-NAV-001"), pytest.mark.severity("P2")]


SITE_DIR = Path(__file__).resolve().parents[2] / "frontend" / "public"
FRAMEWORK_PAGES = {"cis_controls.html", "cis_benchmark.html", "iso27001.html", "nist_csf.html", "gdpr.html", "soc2.html",
                   "iso42001.html", "iso27017.html", "aws_ftr.html", "mvsp.html", "tisax.html", "nis2.html", "nist_800_53.html",
                   "hipaa.html", "pci_dss.html", "c5.html", "csa_ccm.html", "fedramp.html", "hitrust.html", "dora.html",
                   "cri_profile.html", "nydfs.html", "eu_ai_act.html", "nist_ai_rmf.html", "iso27701.html", "iso27018.html",
                   "sspa.html", "nist_privacy.html"}


def _access(page, allowed):
    page.route("**/default/security-agents?view=access*",
               lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json",
                                   body='{"security_paths": %s}' % ("true" if allowed else "false")))


def _labels(page, selector):
    return [t.strip() for t in page.locator(selector).all_inner_texts()]


def _no_real_api(page):
    """Every API call the page makes is answered locally. Registered first, so the specific routes below win; without
    it a framework page's own data request could reach the real API, get 401 and send the page to "/" (flaky)."""
    page.route("**/*.amazonaws.com/default/**", lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json", body="{}"))
    page.route("**/default/profile", lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json",
                                                      body='{"name_required": false}'))


def _open(page, site, path="iso27001.html", allowed=True):
    _no_real_api(page)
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
    for name in ("Issues", "Zero Critical Issues", "Cloud Entitlements (CIEM)", "Policies"):
        assert name in cloud, name
    platform = _labels(page, "#plat-items > .di .nx-t")
    assert "Marketplace" in platform and "Integrations" not in platform, "Integrations and Marketplace are one item"
    assert "Alerts" in platform and "Enterprise & Security role" in platform
    assert "Team & roles" in platform, "roles are easy to find: Team (admin/security/compliance/viewer) and Enterprise"
    assert page.locator('#plat-items [data-page="/settings/team"]').count() == 1
    assert {"Cloud Cost", "Calculators", "Reports", "Projects"} <= set(_labels(page, "#cost-items > .di .nx-t"))
    # Compliance (#307): Frameworks and Customer Trust are groups of their own inside Compliance.
    comp = _labels(page, "#drop-items > .di .nx-t")
    assert comp == ["Cross-Compliance Heatmap", "Security standards", "Privacy", "AI", "Cloud & SaaS", "Sector & region",
                    "Custom Frameworks", "Customer Trust", "Audit Management"]
    assert "ISO 27001:2022" in _labels(page, "#fw-sec-items .nx-t") and "GDPR" in _labels(page, "#fw-priv-items .nx-t")
    pages = [page.locator(f"#{g}-items [data-page]").nth(i).get_attribute("data-page")
             for g in ("fw-sec", "fw-priv", "fw-ai", "fw-cloud", "fw-sector")
             for i in range(page.locator(f"#{g}-items [data-page]").count())]
    expected = {f.name for f in SITE_DIR.glob("*.html")} & FRAMEWORK_PAGES
    assert len(pages) == len(set(pages)) == 28, "every framework exactly once"
    assert set(pages) == expected, set(pages) ^ expected
    assert _labels(page, "#sub-trust-items .nx-t") == ["Trust Center", "Questionnaires"]
    assert _labels(page, "#risk-items .nx-t") == ["Third-Party Risk"]
    # Only pages that exist are in the menu: nothing announced as "Soon" (Stefan, 1 Dec).
    assert page.locator("#sb .nx-soon").count() == 0 and "Soon" not in page.locator("#sb").inner_text()
    assert not page.errors


def test_only_the_group_of_the_current_page_is_open(page, site):
    _open(page, site)
    assert "open" in page.locator("#drop-items").get_attribute("class")
    assert "open" in page.locator("#fw-sec-items").get_attribute("class"), "the family of the current framework opens"
    for closed in ("#fw-priv-items", "#fw-ai-items", "#fw-cloud-items", "#fw-sector-items", "#sub-trust-items"):
        assert "open" not in page.locator(closed).get_attribute("class"), closed
    assert page.locator("#fw-sec-items .di.on .nx-t").inner_text().strip() == "ISO 27001:2022"
    for closed in ("#cloud-items", "#risk-items", "#cost-items", "#plat-items"):
        assert "open" not in (page.locator(closed).get_attribute("class") or ""), closed


def test_after_a_reload_only_the_group_of_the_current_page_is_open(page, site):
    """Codex review: restored or programmatic opening must keep the accordion rule."""
    _open(page, site)
    page.click('[data-key="fw-priv"]')
    page.goto(page.url)
    page.wait_for_selector("#sb .sb-nav .ni-item")
    assert "open" in page.locator("#fw-sec-items").get_attribute("class")
    assert "open" not in page.locator("#fw-priv-items").get_attribute("class")
    page.click("#ni-plat")
    page.evaluate("NiagarosNav.select(document.getElementById('ni-inv'))")
    assert "open" in page.locator("#cloud-items").get_attribute("class")
    assert "open" not in page.locator("#plat-items").get_attribute("class"), "selecting a view closes the other groups"


def test_a_group_toggles_open_and_closed(page, site):
    _open(page, site)
    page.click("#ni-risk")
    assert "open" in page.locator("#risk-items").get_attribute("class")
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
    _no_real_api(page)
    page.route("**/default/profile", lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json",
                                                         body='{"name_required": true}'))
    _access(page, True)
    page.goto(f"{site}/iso27001.html?account_id={ACCOUNT}")
    page.wait_for_url(f"{site}/")


@pytest.mark.flow("E2E-PEOPLE-001")
def test_a_failing_profile_service_never_blocks_a_page(page, site):
    page.add_init_script("localStorage.setItem('niagaros_token', 'test-token')")
    _no_real_api(page)
    page.route("**/default/profile", lambda r: r.fulfill(status=503, headers=CORS, content_type="application/json", body="{}"))
    page.route("**/default/get-dashboard-data**", lambda r: r.fulfill(status=200, headers=CORS, content_type="application/json",
                                                                         body='{"accounts": [], "findings": []}'))
    _access(page, True)
    page.goto(f"{site}/iso27001.html?account_id={ACCOUNT}")
    page.wait_for_selector("#sb .sb-nav .ni-item")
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
    _no_real_api(page)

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



def test_groups_work_as_an_accordion(page, site):
    """Opening a group closes the others on the same level, so the menu never shows everything at once."""
    _open(page, site)
    page.click("#ni-cloud")
    assert "open" in page.locator("#cloud-items").get_attribute("class")
    assert "open" not in page.locator("#drop-items").get_attribute("class"), "Compliance closed when Cloud Security opened"
    page.click("#ni-comp")
    page.click('[data-key="fw-priv"]')
    assert "open" in page.locator("#fw-priv-items").get_attribute("class")
    assert "open" not in page.locator("#fw-sec-items").get_attribute("class"), "one framework family open at a time"
    assert "open" not in page.locator("#cloud-items").get_attribute("class")
