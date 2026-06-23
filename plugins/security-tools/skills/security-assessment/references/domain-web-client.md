# Domain: Web Client — XSS, CSRF, Headers, CORS, Clickjacking

Client-side attacks that run script or forge requests in a victim's session.

## XSS
Find raw-HTML sinks, then trace whether attacker-controlled data reaches them.
- **React**: `dangerouslySetInnerHTML={{__html: x}}` — flag if `x` is user/DB
  content. Plain `{x}` is auto-escaped (safe).
- **Vue**: `v-html="x"` — flag with user input. `{{ }}` safe.
- **Angular**: `[innerHTML]` with `bypassSecurityTrustHtml`.
- **Templating**: Django `|safe`/`mark_safe`, Jinja `|safe`/`autoescape off`,
  Handlebars triple-stache `{{{x}}}`, ERB `raw`/`html_safe`.
- **DOM**: `element.innerHTML =`, `document.write`, `insertAdjacentHTML`,
  `$(...).html()`, `eval`, `location = userInput`, jQuery selectors from input.
- **Sanitizer present?** If content is run through DOMPurify / sanitize-html /
  bleach, check: (a) the library version isn't a known-vulnerable one (cross-ref
  the dependency audit — sanitizers have CVEs), (b) the allowlist doesn't permit
  dangerous tags/attrs/`javascript:` URLs, (c) it runs on every path to the sink.
- **Stored XSS via uploads**: see uploads in `domain-injection-input.md`.
- **Source matters**: admin-authored content rendered to users is lower
  likelihood (gated authoring) but still a real stored-XSS sink — report with
  context, don't dismiss.

## CSRF
- State-changing endpoints using cookie auth need a CSRF defense: anti-CSRF
  token, `SameSite` cookies, or an origin/referer check.
- Pure bearer-token (Authorization header) APIs are generally not CSRF-able
  (token not auto-sent by the browser) — note that and move on.
- Check custom same-origin checks for bypasses (missing Origin handled as allow,
  null origin, suffix matching `evil-site.com.attacker`).

## Security headers (ingress / framework)
Check Caddy/nginx/`next.config`/middleware/helmet for:
- `Strict-Transport-Security` (HSTS) — HTTPS enforcement.
- `Content-Security-Policy` — the strongest XSS mitigation; absence is a real gap.
- `X-Frame-Options` / CSP `frame-ancestors` — clickjacking.
- `X-Content-Type-Options: nosniff` — especially with user-served files.
- `Referrer-Policy`.
Missing headers are usually Low/Medium (defense-in-depth) — but `nosniff` and a
CSP matter more when uploads or raw-HTML sinks exist.

## CORS
- Flag `Access-Control-Allow-Origin: *` **with** `Allow-Credentials: true`
  (invalid+dangerous), or reflecting the request Origin without an allowlist.
- Hasura/GraphQL with unset CORS domain (defaults to `*`) on a public endpoint.

## Open redirect / other client issues
- `redirect(req.query.next)` / `window.location = userInput` without allowlisting.
- `postMessage` handlers without origin checks; `target="_blank"` without
  `rel="noopener"`; prototype pollution (`Object.assign`/merge from user JSON).

## Reporting
For XSS, prove the data path to the sink and whether a sanitizer breaks it.
Reflected XSS = Medium, stored XSS = High. Headers/CORS hardening = Low/Medium
unless they directly enable a higher-severity finding.
