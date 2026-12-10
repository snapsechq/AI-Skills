# Web Application Reconnaissance & Dynamic Discovery (Obscura)

This guide covers exhaustive attack-surface discovery using **Obscura** (`obscura fetch`, `obscura scrape`, and `obscura serve` + CDP).

## 1. Initial Access & Link/Asset Extraction
```bash
# Render page and dump HTML after network settles
obscura fetch <TARGET_URL> --dump html --wait-until networkidle2 --storage-dir ./session-<runId>/obscura_storage

# Extract all links and sub-resource assets (JS bundles, CSS, XHR targets)
obscura fetch <TARGET_URL> --dump links --wait-until networkidle2
obscura fetch <TARGET_URL> --dump assets --wait-until networkidle2
```
*(Add `--allow-private-network` for `localhost` / RFC1918 targets, and `--stealth` if anti-bot/WAF fingerprinting is present.)*

## 2. Interactive SPA Crawling & API Interception (`obscura serve` + CDP)
Start Obscura's CDP server and connect Playwright/Puppeteer to `ws://127.0.0.1:9222`:
```bash
obscura serve --port 9222 --storage-dir ./session-<runId>/obscura_storage
```
- **Click Every Interactive Element:** Traverse all nav bars, menus, tabs, pagination, and modals; record every SPA route (`/#/settings`, `/admin`, `/api/...`).
- **Intercept All XHR/Fetch/GraphQL Traffic:** Use `page.on('request')` and `page.on('response')` to log every endpoint, HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`), request parameters, and response headers.
- **Inspect JS Bundles & Source Maps:** Fetch discovered `.js` and `.js.map` files via `obscura fetch <JS_URL> --dump original` or `obscura scrape` to uncover hidden API routes, internal URLs, and hardcoded secrets.
- **GraphQL Introspection:** If `/graphql` is observed, test `{ __schema { types { name } } }`.

## 3. Register Every Endpoint in `coverage_plan.json`
Add **every** discovered route, form, and API endpoint to `endpoint_checks` in `./session-<runId>/coverage_plan.json` with `"status": "pending"` before beginning Step 3 testing.

## 4. Offensive Recon & Shadow API Discovery (`hunt-spa-api`, `hunt-shadow-api`, `hunt-source-leak`, `hunt-subdomain`)
- **SPA & JS Bundle Mining:** Extract all `<script src>` via `obscura fetch --dump assets`, download bundles, and grep for hidden `/api/v1/`, `/api/v2/`, `/internal/`, `/admin/`, feature flags, and hardcoded keys (`AKIA`, `AIza`, `sk_live_`, JWTs).
- **Shadow / Deprecated API Versions:** For every `/api/v2/...` or `/v3/...` endpoint, probe `/api/v1/...`, `/api/beta/...`, `/api/internal/...` for missing auth or rate limits.
- **OpenAPI / Swagger / `robots.txt` / Soft-404:** Read every `Disallow` line in `robots.txt` and every endpoint in `/openapi.json`/`/swagger.json`—every entry becomes a probe target. Diff large `404` responses against a random baseline path.
- **Dangling Subdomains:** For any subdomain links discovered in JS/HTML, check `dig CNAME <sub > +short` for unclaimed cloud targets.
