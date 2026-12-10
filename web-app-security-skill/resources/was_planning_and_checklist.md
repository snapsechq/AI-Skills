# Web Application Security Assessment Plan & Checklist

When starting an assessment on a web application, formulate an active test plan (`was_test_plan.md`) and execution checklist (`was_test_checklist.md`) in your session directory.

## 1. Web Application Assessment Plan Template (`was_test_plan.md`)

```markdown
# Web Application Security Test Plan

## 1. Target Scope
- Target URL: <TARGET_URL>
- In-Scope Origins: <ALLOWED_ORIGINS>
- Authentication Method: <FORM / TOKEN / NONE>
- Login Endpoint: <LOGIN_URL>

## 2. Assessment Objectives (Exhaustive — Zero Shortcuts)
1. **Reconnaissance & Surface Mapping (Obscura)**:
   - Crawl all routes, navigation links, forms, JS bundles, and source maps via `obscura fetch` / `obscura scrape` / `obscura serve` + CDP.
   - Intercept XHR/Fetch/GraphQL API endpoints via CDP `page.on('request')`.
2. **Authentication & Session Analysis**:
   - Verify cookie flags (`obscura fetch --dump cookies`) for `HttpOnly`, `Secure`, `SameSite`.
   - Test IDOR/BOLA, BFLA, CSRF, JWT weaknesses, and logout invalidation.
3. **Input Validation & Injection Verification**:
   - Test every input field, query param, and JSON body field for XSS, SQLi/NoSQLi, SSTI, Command Injection, Path Traversal, and SSRF.
4. **CORS, Security Headers & Misconfigurations**:
   - Inspect response headers via Obscura CDP (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `HSTS`).
   - Test CORS Origin reflection with credentials and probe exposed `.env`/`.git`/Swagger/source maps.
5. **Coverage Gate & Vulnerability Synthesis**:
   - Pass `python3 scripts/verify_was_coverage.py ./session-<runId>/coverage_plan.json` (exit 0).
   - Output validated findings to `artifacts/results.json`.
```

## 2. Web Application Execution Checklist (`was_test_checklist.md`)

```markdown
# Web Application Assessment Checklist

- [ ] Target Accessibility: Confirm `obscura fetch <TARGET_URL> --dump html --wait-until networkidle2` renders successfully.
- [ ] Authentication: Log in via `obscura serve` + CDP (or `--storage-dir`) if credentials are provided and verify authenticated state.
- [ ] Exhaustive Route & API Discovery: Map all routes, SPA views, JS bundles, and XHR/Fetch/GraphQL endpoints into `coverage_plan.json`.
- [ ] Per-Endpoint Injection Testing: Test every form, query param, and API body for XSS, SQLi, SSTI, Command Injection, Path Traversal, and SSRF.
- [ ] Auth & Access Control Testing: Verify `obscura fetch --dump cookies`, IDOR/BOLA, BFLA, CSRF, and JWT checks.
- [ ] Headers, CORS & Sensitive Files: Inspect CDP response headers, CORS reflection, and `.env`/`.git`/Swagger/source maps.
- [ ] Coverage Gate: Run `python3 scripts/verify_was_coverage.py ./session-<runId>/coverage_plan.json` (must exit 0).
- [ ] Reporting: Save verified findings to `artifacts/results.json` and run `python3 scripts/validate_results.py artifacts/results.json`.
```
