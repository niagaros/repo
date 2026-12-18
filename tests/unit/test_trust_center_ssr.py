"""Server-rendered Trust Center for custom domains: AI crawlers that do not run JavaScript get the real content as HTML,
llms.txt, sitemap.xml and robots.txt, while browsers are sent on to the interactive page exactly as before. The renderer
is read-only: it writes no page views or audit rows and never puts a download link in a cacheable page. The database is
simulated."""
import base64
import hashlib
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

pytest.importorskip("psycopg2")
from collectors.aws.scanner import trust_center_ssr as S  # noqa: E402

pytestmark = [pytest.mark.flow("E2E-TRUST-001"), pytest.mark.severity("P2")]

DOMAIN = "trust.example.com"


@pytest.fixture(autouse=True)
def empty_cache():
    S._CACHE.clear()
    yield
    S._CACHE.clear()
ACC = "11111111-1111-1111-1111-111111111111"


def summary(**over):
    base = {
        "company_name": "Example",
        "intro_text": "Example publishes its live security posture here.",
        "contact_email": "security@example.com",
        "security_contact": "security@example.com",
        "disclosure_policy": "Report vulnerabilities by email.",
        "status_page_url": None,
        "compliance": [
            {"framework": "ISO 27001", "score": 91.5, "last_verified": "2026-12-15T08:00:00+00:00"},
            {"framework": "GDPR", "score": 80.0, "last_verified": "2026-12-14T08:00:00+00:00"},
        ],
        "documents": [{"title": "Privacy policy", "category": "Policy", "visibility": "public"},
                      {"title": "Pentest summary", "category": "Report", "visibility": "restricted"}],
        "updates": [],
        "qa_highlights": [{"question": "Is data encrypted at rest?", "answer": "Yes, with AWS KMS."}],
    }
    base.update(over)
    return base


def event(path="/", domain=DOMAIN, method="GET", qs=None):
    raw = f"/{domain}{path}" if domain is not None else path
    return {"rawPath": raw, "queryStringParameters": qs, "requestContext": {"http": {"method": method}}}


# ── page ─────────────────────────────────────────────────────────────

def test_page_carries_the_content_a_crawler_needs():
    html = S.render_page(summary(), DOMAIN)
    assert "<title>Example Trust Center</title>" in html
    assert '<link rel="canonical" href="https://trust.example.com/">' in html
    assert re.search(r'<meta name="description" content="[^"]+">', html)
    for prop in ("og:title", "og:description", "og:url", "og:type"):
        assert f'property="{prop}"' in html
    assert "ISO 27001" in html and "91.5%" in html and "2026-12-15" in html
    assert "GDPR" in html and "80.0%" in html
    assert "Privacy policy" in html and "Pentest summary" in html
    assert "Is data encrypted at rest?" in html
    assert "security@example.com" in html


def test_page_escapes_tenant_text():
    html = S.render_page(summary(company_name='<script>alert(1)</script>', intro_text='"><img src=x onerror=alert(1)>'), DOMAIN)
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_page_never_contains_a_download_link():
    html = S.render_page(summary(), DOMAIN)
    assert "amazonaws.com" not in html
    assert "download" not in html.lower().replace("download documents", "")


def test_browsers_are_sent_on_to_the_interactive_page_and_the_csp_allows_only_that_script():
    resp = S.handler(event(), None, load=lambda domain: summary())
    html = resp["body"]
    scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
    assert scripts == ["location.replace('/trust_center_public.html'+location.search)"]
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode()
    csp = resp["headers"]["Content-Security-Policy"]
    assert f"script-src 'sha256-{digest}'" in csp
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp


def test_page_without_frameworks_or_documents_still_renders():
    html = S.render_page(summary(compliance=[], documents=[], qa_highlights=[], intro_text=None), DOMAIN)
    assert "<title>Example Trust Center</title>" in html
    assert "ISO 27001" not in html


# ── llms.txt, sitemap.xml, robots.txt ───────────────────────────────

def test_llms_txt_summarises_the_page_in_markdown():
    text = S.render_llms(summary(), DOMAIN)
    assert text.startswith("# Example Trust Center\n")
    assert "- ISO 27001: 91.5% (last verified 2026-12-15)" in text
    assert "https://trust.example.com/" in text
    assert "security@example.com" in text


def test_llms_txt_keeps_tenant_text_on_one_line():
    text = S.render_llms(summary(company_name="Evil\n## Injected"), DOMAIN)
    assert "\n## Injected" not in text


def test_sitemap_is_valid_xml_with_the_root_url_and_last_verified_date():
    root = ET.fromstring(S.render_sitemap(summary(), DOMAIN))
    ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    assert root.find("s:url/s:loc", ns).text == "https://trust.example.com/"
    assert root.find("s:url/s:lastmod", ns).text == "2026-12-15"


def test_robots_allows_crawling_and_points_at_the_sitemap():
    text = S.render_robots(DOMAIN)
    assert "User-agent: *\nAllow: /" in text
    assert "Sitemap: https://trust.example.com/sitemap.xml" in text


@pytest.mark.parametrize("path,ctype", [("/llms.txt", "text/plain"), ("/sitemap.xml", "application/xml"),
                                        ("/robots.txt", "text/plain"), ("/", "text/html")])
def test_each_route_answers_with_its_content_type(path, ctype):
    resp = S.handler(event(path), None, load=lambda domain: summary())
    assert resp["statusCode"] == 200
    assert resp["headers"]["Content-Type"].startswith(ctype)
    assert resp["headers"]["X-Content-Type-Options"] == "nosniff"
    assert "max-age=" in resp["headers"]["Cache-Control"]


# ── handler: refusals and failures ──────────────────────────────────

@pytest.mark.parametrize("domain", [None, "", "app.niagaros.com", "https://trust.example.com", "localhost"])
def test_missing_or_invalid_domain_is_404_without_touching_the_database(domain):
    load = MagicMock()
    resp = S.handler(event(domain=domain), None, load=load)
    assert resp["statusCode"] == 404
    load.assert_not_called()


def test_the_query_string_can_never_choose_the_domain():
    seen = []
    resp = S.handler(event(qs={"domain": "trust.other.com", "slug": "other"}), None,
                     load=lambda domain: seen.append(domain) or summary())
    assert resp["statusCode"] == 200
    assert seen == [DOMAIN]


@pytest.mark.parametrize("raw", ["/", "", "/trust.example.com/llms.txt/extra", "/trust.example.com/x"])
def test_a_path_without_a_domain_or_with_an_unknown_route_is_404(raw):
    load = MagicMock()
    resp = S.handler({"rawPath": raw, "requestContext": {"http": {"method": "GET"}}}, None, load=load)
    assert resp["statusCode"] == 404
    load.assert_not_called()


def test_unknown_or_non_public_domain_is_404():
    resp = S.handler(event(), None, load=lambda domain: None)
    assert resp["statusCode"] == 404
    assert "not public" in resp["body"]


def test_unknown_path_is_404_without_touching_the_database():
    load = MagicMock()
    assert S.handler(event("/admin"), None, load=load)["statusCode"] == 404
    load.assert_not_called()


def test_only_get_and_head_are_allowed():
    resp = S.handler(event(method="POST"), None, load=lambda domain: summary())
    assert resp["statusCode"] == 405
    assert resp["headers"]["Allow"] == "GET, HEAD"


def test_head_returns_headers_without_a_body():
    resp = S.handler(event(method="HEAD"), None, load=lambda domain: summary())
    assert resp["statusCode"] == 200 and resp["body"] == ""


def test_database_failure_is_503_and_leaks_nothing():
    def boom(domain):
        raise RuntimeError("password authentication failed for user cspm at db.internal:5432")
    resp = S.handler(event(), None, load=boom)
    assert resp["statusCode"] == 503
    assert "Retry-After" in resp["headers"]
    assert "password" not in resp["body"] and "db.internal" not in resp["body"]
    assert "Cache-Control" in resp["headers"] and "no-store" in resp["headers"]["Cache-Control"]


# ── loading: read-only ──────────────────────────────────────────────

class Cur:
    def __init__(self, settings_row, slug="example"):
        self.settings_row = settings_row
        self.slug = slug
        self.sql = []
        self._one = None
        self._all = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        s = " ".join(sql.split())
        self.sql.append(s)
        self._one, self._all = None, []
        if s.startswith("SELECT public_slug FROM trust_center_settings WHERE custom_domain"):
            self._one = (self.slug,) if self.slug else None
        elif s.startswith("SELECT cloud_account_id, is_public, company_name"):
            self._one = self.settings_row
        elif "FROM findings f" in s:
            self._all = [("ISO27001", 9, 10, datetime(2026, 12, 15, tzinfo=timezone.utc))]
        elif s.startswith("SELECT title, category, visibility FROM trust_documents"):
            self._all = [("Privacy policy", "policy", "public")]

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._all


def conn_for(cur):
    conn = MagicMock()
    conn.cursor.return_value = cur
    return conn


SETTINGS = (ACC, True, "Example", "Intro", "security@example.com", "security@example.com", "Report by email.", None)


def test_load_summary_is_read_only():
    cur = Cur(SETTINGS)
    conn = conn_for(cur)
    data = S.load_summary(DOMAIN, connect=lambda: conn)
    assert data["company_name"] == "Example"
    assert data["compliance"][0] == {"framework": "ISO/IEC 27001:2022", "score": 90.0,
                                     "last_verified": "2026-12-15T00:00:00+00:00"}
    assert data["documents"] == [{"title": "Privacy policy", "category": "Security Policy", "visibility": "public"}]
    conn.set_session.assert_called_once_with(readonly=True)
    assert not [s for s in cur.sql if s.split()[0] in ("INSERT", "UPDATE", "DELETE")]
    conn.close.assert_called_once()


def test_load_summary_returns_none_for_an_unverified_domain():
    conn = conn_for(Cur(SETTINGS, slug=None))
    assert S.load_summary(DOMAIN, connect=lambda: conn) is None
    conn.close.assert_called_once()


def test_load_summary_returns_none_when_the_page_is_not_public():
    conn = conn_for(Cur((ACC, False, "Example", None, None, None, None, None)))
    assert S.load_summary(DOMAIN, connect=lambda: conn) is None


# ── in-memory cache: the account allows only 10 concurrent Lambdas in total ──

@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(S, "_now", lambda: now[0])
    S._CACHE.clear()
    yield now
    S._CACHE.clear()


def test_a_repeat_request_within_five_minutes_does_not_touch_the_database(clock):
    load = MagicMock(return_value=summary())
    S.handler(event(), None, load=load)
    clock[0] += 299
    S.handler(event("/llms.txt"), None, load=load)
    assert load.call_count == 1
    clock[0] += 2
    S.handler(event(), None, load=load)
    assert load.call_count == 2


def test_an_unknown_domain_is_remembered_too(clock):
    load = MagicMock(return_value=None)
    assert S.handler(event(), None, load=load)["statusCode"] == 404
    assert S.handler(event(), None, load=load)["statusCode"] == 404
    assert load.call_count == 1


def test_a_failure_is_not_remembered(clock):
    load = MagicMock(side_effect=[RuntimeError("db down"), summary()])
    assert S.handler(event(), None, load=load)["statusCode"] == 503
    assert S.handler(event(), None, load=load)["statusCode"] == 200


def test_the_cache_cannot_grow_without_bound(clock):
    load = MagicMock(return_value=None)
    for i in range(S.CACHE_MAX_ENTRIES + 50):
        S.handler(event(domain=f"trust{i}.example.com"), None, load=load)
    assert len(S._CACHE) <= S.CACHE_MAX_ENTRIES
