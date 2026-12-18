# Digital domains (GitHub issue #272)

Added 2026-10-26. This covers the part of #272 assigned to this branch: `app.niagaros.com`, `trust.niagaros.com`,
`trust.domits.com` and `developers.niagaros.com`.

## What is built

| Domain | Served by | Status |
|---|---|---|
| `app.niagaros.com` | Amplify app `d3joqokkaynfaq`, branch `main` | DNS records added at SiteGround on 2026-10-30 |
| `trust.niagaros.com` | Same app, branch `sofyan-dev` for now; the host picks the Trust Center | DNS records added at SiteGround and TXT verified on 2026-10-30. The first association (26 Oct) timed out and was recreated, which changed the CloudFront target |
| `trust.domits.com` | Same app, branch `sofyan-dev` for now | Live (HTTPS); DNS records added in the Domits Route 53 on 2026-10-26. Waits for the Domits TXT verification |
| `developers.niagaros.com` | GitBook, from `docs/developers/` (Git Sync) | Content ready; needs a GitBook space with this domain |

### Trust Center on a company's own domain

- Settings page (`trust_center.html`, card "Custom domain"): the admin enters a hostname. The API stores it
  unverified, with a random token, and shows a TXT record `_niagaros-trust.<domain>` = `niagaros-verify=<token>`.
- "Verify" looks the record up over DNS-over-HTTPS (`DOH_URL`, default Cloudflare). A failed lookup returns 503 and
  never counts as "record absent". A missing record ends an earlier verification.
- Only verified domains are unique (partial unique index, migration `036`), so an unverified claim can never block
  the real owner. `app.niagaros.com` and the other Niagaros hosts can never be claimed.
- `GET /trust-center?domain=<host>` (public) returns the Trust Center for a verified domain only.
- On a host other than the app hosts, `index.html` sends visitors to `trust_center_public.html`. That page then
  ignores `?slug=` and only asks for its own hostname, so `trust.domits.com/?slug=other` cannot show another
  company's page under the Domits address.
- Approval emails keep using the Niagaros host for download links, because a verified domain may not have HTTPS yet.

### Server-rendered page for AI crawlers

`trust_center_public.html` fills itself with JavaScript. AI crawlers (GPTBot, ClaudeBot, PerplexityBot) do not run
JavaScript, so they see an empty page on a customer's Trust Center domain. `trust_center_ssr.py` answers that domain
with the same public content as plain HTML, plus `llms.txt`, `sitemap.xml` and `robots.txt`.

```
trust.domits.com/  ──▶ Amplify custom rule (that host only; /, /llms.txt, /sitemap.xml, /robots.txt)
                          │ 200 rewrite
                          ▼
                   Lambda trust-center-ssr (function URL) /trust.domits.com/<path>
                          │ read-only transaction, verified + public domains only
                          ▼
                   HTML ──▶ a crawler reads the content
                     └── inline script ──▶ a browser goes on to /trust_center_public.html, as before
```

- Read-only: no page-view count, no audit row and no presigned download link in a cached page.
- The generic security-posture text is left out, because it is Niagaros documentation and not the customer's own.
- The CSP allows only the one redirect script, by hash. Responses are cached for 5 minutes; errors are `no-store`.
- Every other path (logo, scripts, `trust_center_public.html`, download links) is still served by Amplify.
- The domain is the first path segment, fixed by the rule's target. It is never read from the query string, so
  `trust.domits.com/?domain=other.com` cannot show another company's page under the Domits address.

Deployed 18 December 2026: Lambda `trust-center-ssr` (eu-west-1, package of `trust-center-handler` plus this file),
function URL `https://m44upx5a4kw22uw45wr5iralou0otefs.lambda-url.eu-west-1.on.aws/` (public, read-only).

Rollout, each step only after the previous one checks out:

1. Deploy `trust-center-ssr` as a new Lambda next to `trust-center-handler`, with the same package, role and
   environment, handler `collectors.aws.scanner.trust_center_ssr.handler`, and a function URL. Nothing existing changes.
   Reserved concurrency is not possible: the account allows 10 concurrent executions in total (checked 18 December)
   and AWS keeps 10 unreserved. The Lambda therefore keeps each domain's content in memory for 5 minutes, so repeat
   requests do not hold executions open on the database. Raising the account quota (Service Quotas, Lambda
   concurrent executions) would remove this shared limit for the whole backend.
2. Test the function URL directly: `curl "<function-url>/trust.domits.com/"`, also with `-A GPTBot`, and the three files.
3. Save the current Amplify rules (`aws amplify get-app --app-id d3joqokkaynfaq --query app.customRules`).
4. Add the host rule on the unused `develop` branch host first, above the existing SPA rule, and check that
   `app.niagaros.com` and `trust.domits.com` still behave as before.
5. Only then add the rules for the customer domain. Rollback: put the saved rules back with `aws amplify update-app`.

Tested 18 December 2026 on this app (classic custom rules), then rolled back to the saved rules:

- A path rule with an external target works as a reverse proxy (`/probe` -> function URL, status 200).
- A rule whose source names a host (`https://develop.d3joqokkaynfaq.amplifyapp.com/...`) is ignored; the request
  falls through to the SPA rule. Custom rules cannot be limited to one domain, so steps 4 and 5 above are not
  possible on this app: a rule for `/` or `/llms.txt` would also apply to `app.niagaros.com`.
- Amplify serves pages with `s-maxage=31536000`, and the CDN ignores the query string. A rule change does not
  reach an already cached path until the next deployment of that branch.

Routes that remain, both of which move `trust.domits.com` off this app's CloudFront and so change Domits DNS:
a CloudFront distribution in front of the function URL and Amplify, or a second small Amplify app for customer
domains whose path rules proxy to the function URL and to the trust branch. Either needs a planned switch.

Note: in Amplify, `trust.niagaros.com` and `trust.domits.com` currently serve the `sofyan-dev` branch and
`app.niagaros.com` serves `main` (checked 18 December). The server-rendered page does not depend on the branch,
because it lives in a Lambda and an app-level rule.

### Security headers

`customHttp.yml` (repo root, Amplify monorepo format) sets HSTS, X-Frame-Options DENY, nosniff, Referrer-Policy,
Permissions-Policy and a CSP with `frame-ancestors 'none'; object-src 'none'; base-uri 'self'`. The CSP does not
restrict scripts yet, because the standalone pages still use inline scripts and CDN libraries. HTTP to HTTPS is
handled by Amplify/CloudFront.

### Other changes

- The auditor invite link only uses the request origin when it is one of our own app hosts. Before, any
  `*.amplifyapp.com` origin was accepted, so an attacker's Amplify app could receive invite links.
- The Trust Center handler refuses ids that are not canonical UUIDs before `tenant_auth.guard` runs (see open item 1).

## Steps that need someone with access

### 1. SiteGround (niagaros.com DNS)

| Type | Name | Value |
|---|---|---|
| CNAME | `_300e373fc99208e65085f6b43f546c95` | `_266383a255706bf364ad333424a406c6.wzccmgtwzk.acm-validations.aws.` |
| CNAME | `app` | `dk5ppe8zpz66a.cloudfront.net` |
| CNAME | `trust` | `dk5ppe8zpz66a.cloudfront.net` |
| TXT | `_niagaros-trust.trust` | `niagaros-verify=acda09580364326900a1aea50d7c7f5c` (set for the Niagaros account on 2026-10-26) |
| CNAME | `developers` | the target GitBook shows when you add the custom domain (step 3) |

### 2. Domits (domits.com DNS, Route 53 in the Domits AWS account)

| Type | Name | Value |
|---|---|---|
| CNAME | `_f8d026c1d039122f98ea860f353aa4a9.domits.com` | `_9c1b34f0e06f78d4370b869115b2973e.wzccmgtwzk.acm-validations.aws.` |
| CNAME | `trust.domits.com` | `dlvm613unyqmq.cloudfront.net` |
| TXT | `_niagaros-trust.trust.domits.com` | shown on the Domits Trust Center settings page after a Domits admin enters `trust.domits.com` |

The Domits Trust Center must also be switched to public, or the domain shows "not public".

### 3. GitBook (developers.niagaros.com)

1. Create a GitBook space "Niagaros Developers" and enable Git Sync with `niagaros/repo`, branch `main`, project
   directory `docs/developers` (`.gitbook.yaml` is there).
2. In the space, add the custom domain `developers.niagaros.com` and put the CNAME it shows at SiteGround.

### 4. After DNS

- Amplify issues the certificate once the validation CNAMEs resolve (`aws amplify get-domain-association`).
  Amplify gives up after about 72 hours without DNS; then delete and recreate the association.
- The host routing only works once this branch is merged into `main`, because the domains serve `main`.
- Add `https://app.niagaros.com` to the callback URLs of the GitHub OAuth app (its owner must do this) and set
  `FRONTEND_BASE_URL` / `APP_BASE_URL` on the Lambdas to `https://app.niagaros.com` once the domain is live.

## Open items

1. `tenant_auth.guard` skips a `cloud_account_id` or REFS id that is not a canonical UUID, while PostgreSQL also
   accepts other spellings (32 hex digits, braces). The Trust Center handler now checks this itself; CIEM, AI
   Inventory and Security Agents already validate the id before the guard. The other handlers still need a check.
   Fixing it inside the guard needs care, because some REFS keys (`audit_detail`, `gap_data`, `list_scenarios`, …)
   are aliases whose values may not be ids.
2. The rest of #272 (www, auth, api, docs, marketplace, partners, status, security, academy, community, support,
   staging/dev environments) is not part of this branch.
