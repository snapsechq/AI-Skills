# HTTP Security Headers, CORS & Misconfigurations (Obscura)

Inspect HTTP response headers, cross-origin policies, and exposed sensitive artifacts across **every** discovered route and API endpoint.

## 1. Inspecting HTTP Response Headers via Obscura CDP
In your `obscura serve` + Playwright/Puppeteer session, inspect `res.headers()` from `page.on('response')` (or `curl -sI <URL>`):
- **`Content-Security-Policy` (CSP):** Missing, or weak (`unsafe-inline`, `unsafe-eval`, `*`).
- **`X-Frame-Options` / CSP `frame-ancestors`:** Missing anti-clickjacking protection on sensitive pages.
- **`X-Content-Type-Options`:** Missing `nosniff`.
- **`Strict-Transport-Security` (HSTS):** Missing on HTTPS origins.
- **Information Disclosure Headers:** Verbose `Server`, `X-Powered-By`, or `X-AspNet-Version` headers.

## 2. Cross-Origin Resource Sharing (CORS) Verification
Test both root pages and authenticated API endpoints with arbitrary `Origin` headers:
```bash
curl -sI -H "Origin: https://attacker.example.com" -H "Cookie: <SESSION_COOKIE>" <API_ENDPOINT>
```
Flag as **High/Medium** if the server reflects `Access-Control-Allow-Origin: https://attacker.example.com` (or `null`) **together with** `Access-Control-Allow-Credentials: true`.

## 3. Exposed Sensitive Files, Debug Endpoints & Stack Traces
Probe with `obscura fetch` / `obscura scrape` / `curl`:
- `/.env`, `/.git/HEAD`, `/.git/config`, `/config.json`, `/phpinfo.php`
- `/swagger-ui.html`, `/openapi.json`, `/api-docs`, `/graphql`
- `/actuator/env`, `/actuator/heapdump`, `/metrics`, `/debug/vars`
- JavaScript source maps (`*.js.map`) leaking source code or internal endpoints
- Malformed input triggers returning full stack traces, DB schemas, or internal file paths.

## 4. Offensive Cache, Smuggling & Host Header Attacks (`hunt-cache-poison`, `hunt-http-smuggling`, `hunt-host-header`, `hunt-clickjacking`)
- **Web Cache Poisoning (`hunt-cache-poison`):** Probe unkeyed headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`) with a cache-buster query param (`?cb=123`) to see if poisoned values are reflected and cached (`X-Cache: HIT`).
- **Host Header Attacks (`hunt-host-header`):** Test `Host: evil.com` and duplicate `Host` headers for password-reset poisoning, cache poisoning, or internal vhost routing bypass.
- **HTTP Request Smuggling (`hunt-http-smuggling`):** Test non-destructive `CL.TE` / `TE.CL` timing differentials on reverse-proxied targets.
- **Clickjacking (`hunt-clickjacking`):** Verify whether sensitive state-changing pages (account deletion, 2FA disable, payment) lack both `X-Frame-Options` and CSP `frame-ancestors`.
