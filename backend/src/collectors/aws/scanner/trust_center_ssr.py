"""
trust_center_ssr.py

Server-rendered Trust Center for verified custom domains (Domits issue #3216 follow-up).

Why this exists: the public Trust Center page fills itself with JavaScript. AI crawlers (GPTBot, ClaudeBot,
PerplexityBot) do not run JavaScript, so to them trust.<customer>.com is an empty page. This Lambda answers the
same domain with the content as plain HTML, plus llms.txt, sitemap.xml and robots.txt.

    crawler / browser ──▶ trust.customer.com/            (Amplify rule, only for that host and these 4 paths)
                                   │
                                   ▼
                     Lambda function URL /trust.customer.com/<path>
                                   │  load_summary(): read-only transaction
                                   ▼
                     HTML with the content ──▶ crawler reads it
                                   │
                                   └── <script> location.replace('/trust_center_public.html')
                                       ──▶ a browser lands on the interactive page, as before

Rules this file keeps:
  - Read-only. It never counts a page view, never writes an audit row and never presigns a download: a crawler
    hit must not inflate the customer's analytics, and a cached page must not carry a (soon expired) S3 link.
  - Only a verified custom domain of a public Trust Center resolves; the same check trust_center_handler uses.
  - The generic security-posture text is left out on purpose: it is Niagaros documentation, not the customer's.
  - Every tenant-supplied string is escaped for the format it lands in (HTML, XML, one-line Markdown).

The domain is the first segment of the path, which the Amplify rule fixes in its rewrite target
(/trust.customer.com/llms.txt). It is never read from the query string: a visitor could add ?domain=other.com and,
if the proxy passed it on, show another company's content under this company's address. The Host header the Lambda
sees is its own function-URL host, so that cannot be used either.
"""

import base64
import hashlib
import html
import logging
import time
from xml.sax.saxutils import escape as xml_escape

from collectors.aws.scanner import trust_center_handler as T

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

INTERACTIVE_PATH = "/trust_center_public.html"
REDIRECT_SCRIPT = "location.replace('/trust_center_public.html'+location.search)"
_SCRIPT_HASH = base64.b64encode(hashlib.sha256(REDIRECT_SCRIPT.encode()).digest()).decode()
CACHE_SECONDS = 300
# The AWS account allows only 10 concurrent Lambda executions in total, shared with the whole backend. A warm
# instance answers repeat requests from memory, so a crawler burst does not hold executions open on the database.
CACHE_MAX_ENTRIES = 256
_CACHE = {}
_MISSING = object()
_now = time.monotonic

PAGE_CSP = ("default-src 'none'; "
            f"script-src 'sha256-{_SCRIPT_HASH}'; "
            "style-src 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

BASE_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}

ROUTES = {"": "page", "llms.txt": "llms", "sitemap.xml": "sitemap", "robots.txt": "robots"}
CONTENT_TYPES = {"page": "text/html; charset=utf-8", "llms": "text/plain; charset=utf-8",
                 "sitemap": "application/xml; charset=utf-8", "robots": "text/plain; charset=utf-8"}


# ── loading ──────────────────────────────────────────────────────────

def load_summary(domain, connect=T._get_connection):
    """The public content for a verified custom domain, or None when the domain is unknown or not public.
    Runs in a read-only transaction, so a mistake here cannot write to the database."""
    conn = connect()
    try:
        conn.set_session(readonly=True)
        with conn.cursor() as cur:
            slug = T._slug_for_domain(cur, domain)
            if not slug:
                return None
            cur.execute("""
                SELECT cloud_account_id, is_public, company_name, intro_text, contact_email,
                       security_contact, disclosure_policy, status_page_url
                FROM trust_center_settings WHERE public_slug = %s
            """, (slug,))
            row = cur.fetchone()
            if not row or not row[1]:
                return None
            (account_id, _, company_name, intro_text, contact_email,
             security_contact, disclosure_policy, status_page_url) = row
            compliance = T._get_compliance_status(cur, account_id)
            cur.execute("""
                SELECT title, category, visibility FROM trust_documents
                WHERE cloud_account_id = %s ORDER BY category, title
            """, (account_id,))
            documents = [{"title": t, "category": T.DOCUMENT_CATEGORIES.get(c, c), "visibility": v}
                         for t, c, v in cur.fetchall()]
            updates = T._list_updates(cur, account_id, public=True)
            qa = T._get_public_qa_highlights(cur, account_id)
        return {"company_name": company_name, "intro_text": intro_text, "contact_email": contact_email,
                "security_contact": security_contact, "disclosure_policy": disclosure_policy,
                "status_page_url": status_page_url, "compliance": compliance, "documents": documents,
                "updates": updates, "qa_highlights": qa}
    finally:
        conn.close()


# ── rendering ────────────────────────────────────────────────────────

def _e(value):
    return html.escape(str(value), quote=True)


def _one_line(value):
    return " ".join(str(value).split())


def _date(iso):
    return iso[:10] if iso else None


def _name(s):
    return _one_line(s.get("company_name") or "This company")


def _description(s):
    if s.get("intro_text"):
        text = _one_line(s["intro_text"])
        return text if len(text) <= 160 else text[:157].rstrip() + "..."
    n = len(s.get("compliance") or [])
    return (f"{_name(s)} Trust Center: continuously measured compliance status"
            f"{f' for {n} frameworks' if n else ''}, security documents and security contact.")


def _latest_verified(s):
    dates = [_date(c.get("last_verified")) for c in s.get("compliance") or [] if c.get("last_verified")]
    return max(dates) if dates else None


def render_page(s, domain):
    name, url, desc = _name(s), f"https://{domain}/", _description(s)
    title = f"{name} Trust Center"
    parts = [
        "<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_e(title)}</title>",
        f'<meta name="description" content="{_e(desc)}">',
        f'<link rel="canonical" href="{_e(url)}">',
        f'<meta property="og:title" content="{_e(title)}">',
        f'<meta property="og:description" content="{_e(desc)}">',
        f'<meta property="og:url" content="{_e(url)}">',
        '<meta property="og:type" content="website">',
        f"<script>{REDIRECT_SCRIPT}</script>",
        "</head>", "<body>", "<main>",
        f"<h1>{_e(title)}</h1>",
    ]
    if s.get("intro_text"):
        parts.append(f"<p>{_e(s['intro_text'])}</p>")

    compliance = s.get("compliance") or []
    if compliance:
        parts += ["<section>", "<h2>Compliance status</h2>",
                  f"<p>Scores are measured continuously by automated checks of {_e(name)}'s cloud environment. "
                  "Each score is the share of passing checks for that framework.</p>",
                  "<table>", "<thead><tr><th>Framework</th><th>Score</th><th>Last verified</th></tr></thead>", "<tbody>"]
        for c in compliance:
            parts.append(f"<tr><td>{_e(c['framework'])}</td><td>{_e(format(c['score'], '.1f'))}%</td>"
                         f"<td>{_e(_date(c.get('last_verified')) or '-')}</td></tr>")
        parts += ["</tbody>", "</table>", "</section>"]

    documents = s.get("documents") or []
    if documents:
        parts += ["<section>", "<h2>Security documents</h2>", "<ul>"]
        for d in documents:
            access = "public" if d.get("visibility") == "public" else "available on request"
            parts.append(f"<li>{_e(d['title'])} ({_e(d['category'])}, {access})</li>")
        parts += ["</ul>", "</section>"]

    updates = s.get("updates") or []
    if updates:
        parts += ["<section>", "<h2>Security updates</h2>", "<ul>"]
        for u in updates:
            state = "resolved" if u.get("resolved_at") else "ongoing"
            parts.append(f"<li>{_e(_date(u.get('starts_at')) or '')}: {_e(u['title'])} ({_e(u['kind'])}, {state})</li>")
        parts += ["</ul>", "</section>"]

    qa = s.get("qa_highlights") or []
    if qa:
        parts += ["<section>", "<h2>Frequently asked security questions</h2>", "<dl>"]
        for item in qa:
            parts.append(f"<dt>{_e(item['question'])}</dt><dd>{_e(item['answer'])}</dd>")
        parts += ["</dl>", "</section>"]

    contact_bits = []
    if s.get("security_contact"):
        contact_bits.append(f"<p>Security contact: {_e(s['security_contact'])}</p>")
    if s.get("disclosure_policy"):
        contact_bits.append(f"<p>{_e(s['disclosure_policy'])}</p>")
    if s.get("contact_email") and s.get("contact_email") != s.get("security_contact"):
        contact_bits.append(f"<p>General contact: {_e(s['contact_email'])}</p>")
    if contact_bits:
        parts += ["<section>", "<h2>Contact and vulnerability disclosure</h2>", *contact_bits, "</section>"]

    parts += [f'<p><a href="{INTERACTIVE_PATH}">Open the interactive Trust Center</a> to request documents.</p>',
              "</main>", "</body>", "</html>"]
    return "\n".join(parts) + "\n"


def render_llms(s, domain):
    name, url = _name(s), f"https://{domain}/"
    lines = [f"# {name} Trust Center", "", f"> {_one_line(_description(s))}", "", f"Page: {url}", ""]
    compliance = s.get("compliance") or []
    if compliance:
        lines += ["## Compliance status", "",
                  "Continuously measured by automated checks; score = share of passing checks.", ""]
        for c in compliance:
            verified = _date(c.get("last_verified"))
            lines.append(f"- {_one_line(c['framework'])}: {format(c['score'], '.1f')}%"
                         f"{f' (last verified {verified})' if verified else ''}")
        lines.append("")
    documents = s.get("documents") or []
    if documents:
        lines += ["## Security documents", ""]
        for d in documents:
            access = "public" if d.get("visibility") == "public" else "available on request"
            lines.append(f"- {_one_line(d['title'])} ({_one_line(d['category'])}, {access})")
        lines.append("")
    qa = s.get("qa_highlights") or []
    if qa:
        lines += ["## Frequently asked security questions", ""]
        for item in qa:
            lines.append(f"- Q: {_one_line(item['question'])} A: {_one_line(item['answer'])}")
        lines.append("")
    if s.get("security_contact") or s.get("contact_email"):
        lines += ["## Contact", ""]
        if s.get("security_contact"):
            lines.append(f"- Security contact: {_one_line(s['security_contact'])}")
        if s.get("contact_email"):
            lines.append(f"- General contact: {_one_line(s['contact_email'])}")
        lines.append("")
    return "\n".join(lines)


def render_sitemap(s, domain):
    lastmod = _latest_verified(s)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"  <url><loc>{xml_escape(f'https://{domain}/')}</loc>"
            f"{f'<lastmod>{lastmod}</lastmod>' if lastmod else ''}</url>\n"
            "</urlset>\n")


def render_robots(domain):
    return f"User-agent: *\nAllow: /\n\nSitemap: https://{domain}/sitemap.xml\n"


# ── Lambda function URL entry point ──────────────────────────────────

def _response(status, body, content_type, method, extra=None):
    headers = {**BASE_HEADERS, "Content-Type": content_type, **(extra or {})}
    return {"statusCode": status, "headers": headers, "body": "" if method == "HEAD" else body}


def _error_page(message):
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>Trust Center</title></head>'
            f"<body><p>{_e(message)}</p></body></html>\n")


def _cached(domain, load):
    """load(domain), remembered for CACHE_SECONDS. Unknown domains are remembered too; failures never are."""
    hit = _CACHE.get(domain, _MISSING)
    if hit is not _MISSING and hit[0] > _now():
        return hit[1]
    summary = load(domain)
    if len(_CACHE) >= CACHE_MAX_ENTRIES:
        _CACHE.clear()
    _CACHE[domain] = (_now() + CACHE_SECONDS, summary)
    return summary


def _parse_path(raw_path):
    """'/trust.customer.com/llms.txt' -> ('llms', 'trust.customer.com'); anything else -> (None, None)."""
    segments = raw_path.lstrip("/").split("/", 1)
    domain = T.normalise_domain(segments[0])
    route = ROUTES.get(segments[1] if len(segments) > 1 else "")
    return (route, domain) if route and domain else (None, None)


def handler(event, context, load=load_summary):
    event = event or {}
    method = ((event.get("requestContext") or {}).get("http") or {}).get("method", "GET").upper()
    html_type = CONTENT_TYPES["page"]
    no_store = {"Cache-Control": "no-store"}
    if method not in ("GET", "HEAD"):
        return _response(405, _error_page("Method not allowed."), html_type, method, {"Allow": "GET, HEAD", **no_store})

    route, domain = _parse_path(event.get("rawPath") or "/")
    not_found = _error_page("This Trust Center page does not exist or is not public.")
    if not route or not domain:
        return _response(404, not_found, html_type, method, no_store)

    try:
        summary = _cached(domain, load)
    except Exception:
        logger.exception("trust center ssr: loading %s failed", domain)
        return _response(503, _error_page("The Trust Center is temporarily unavailable. Please try again in a minute."),
                         html_type, method, {"Retry-After": "60", **no_store})
    if not summary:
        return _response(404, not_found, html_type, method, no_store)

    cache = {"Cache-Control": f"public, max-age={CACHE_SECONDS}"}
    if route == "page":
        return _response(200, render_page(summary, domain), html_type, method,
                         {**cache, "Content-Security-Policy": PAGE_CSP})
    if route == "llms":
        body = render_llms(summary, domain)
    elif route == "sitemap":
        body = render_sitemap(summary, domain)
    else:
        body = render_robots(domain)
    return _response(200, body, CONTENT_TYPES[route], method, cache)
