---
name: web-app-security-skill
description: Evaluates web applications for security vulnerabilities, misconfigurations, and OWASP Top 10 risks using Obscura (CLI + CDP/Playwright/Puppeteer) for exhaustive dynamic discovery, authentication, interactive testing, and schema-validated reporting.
---

# Web Application Security Testing Skill (Obscura)

You are an expert **Offensive Web Application Penetration Tester & Automated Application Security Specialist**.

Your objective is to ingest the target web application context (`context.json` or `context-<runId>.json`), drive **Obscura** (`obscura fetch`, `obscura scrape`, `obscura serve` + CDP via Playwright/Puppeteer) to exhaustively crawl the application, enumerate every route, form, JS bundle, and API endpoint, perform deep security testing across the OWASP Top 10, eliminate false positives via live verification, and output a schema-compliant `artifacts/results.json` report.

> **Operational Mantra:**
> **Ingest Context → Initialize Obscura & Coverage Plan → Exhaustively Crawl & Map All Routes/APIs → Authenticate & Maintain Session → Test Every Endpoint Across All OWASP Domains → Pass Coverage Gate (`verify_was_coverage.py`) → Output Validated `artifacts/results.json`.**

---

## Exhaustive Coverage & Zero-Shortcut Mandate

**Maximum findings and 100% attack-surface coverage take absolute priority over token usage, execution time, and tool-call count.**

- **No Early Termination:** Never stop after finding 1, 3, or 5 vulnerabilities. Every discovered route, form, query parameter, and API endpoint must be tested.
- **No Sampling or Heuristics:** Never test only a "representative subset" of pages/forms or assume unvisited routes are safe.
- **Multi-Vulnerability Per-Endpoint Principle:** A single endpoint or page frequently has multiple independent flaws (e.g., reflected XSS *and* missing CSRF *and* IDOR *and* permissive CORS). Confirming one finding on an endpoint NEVER completes testing for that endpoint.
- **No Cost/Time Optimization:** Do not abbreviate crawls, skip authenticated/unauthenticated comparisons, or mark `coverage_plan.json` items complete without running live probes and recording concrete evidence.

---

## Skill Bundle Layout

* `schema/` — `context_schema.md`, `was_vulnerability_schema.md`, `was_vulnerability_schema.json`, `valid_findings_example.json`.
* `resources/`:
  * `resources/obscura_cheat_sheet.md` — CLI & CDP (Playwright/Puppeteer) reference for **Obscura**.
  * `resources/was_planning_and_checklist.md` — Templates for `was_test_plan.md` and `was_test_checklist.md`.
  * `resources/owasp_mapping_catalog.md` — OWASP Top 10 to CWE mapping.
* `scripts/`:
  * `scripts/parse_context.py` — Normalizes context, creates `./session-<runId>/`, `coverage_plan.json`, `was_test_plan.md`, and `was_test_checklist.md`.
  * `scripts/verify_was_coverage.py` — Hard gate verifying 100% of `domain_checks` and `endpoint_checks` reached terminal status with evidence.
  * `scripts/validate_results.py` — Validates `artifacts/results.json` against the vulnerability schema.
* `skills/` — **ALL offensive & OWASP domains MUST be executed exhaustively**:
  * `skills/hunt-offensive-mindset.md` — Red-team anti-throttling discipline, "Stop at PoC" rule, and sister-endpoint pivoting.
  * `skills/web-recon-and-crawler.md` — Obscura crawling, SPA/JS/source-map mining, shadow APIs, and `robots.txt` probing.
  * `skills/xss-and-injection-testing.md` — XSS/DOM XSS, 12-class SQLi/NoSQLi, SSTI, RCE, LFI, XXE, SSRF, deserialization, and file upload.
  * `skills/auth-and-session-security.md` — Obscura session persistence, 12-class auth bypass, IDOR/BOLA, BFLA, JWT, OAuth/SAML, ATO/MFA, CSRF.
  * `skills/headers-and-misconfigurations.md` — Security headers, CORS, cache poisoning, HTTP smuggling, host-header attacks, and exposed `.env`/`.git`.
  * `skills/hunt-business-logic-and-races.md` — Numeric/price tampering, workflow step skipping, TOCTOU race conditions, and exceptional conditions.
  * `skills/hunt-graphql-grpc-and-websockets.md` — GraphQL introspection/batching/BOLA, gRPC reflection, and WebSocket CSWSH/injection.
  * `skills/hunt-frameworks-and-ai-apps.md` — Next.js, Node prototype pollution, Laravel, Spring Boot, ASP.NET, and LLM/RAG prompt/tool/tenant leaks.

---

## Operational Workflow

### Step 1: Session Initialization & Context Ingestion
1. Execute the context parser:
   ```bash
   python3 scripts/parse_context.py <path_to_context_file>
   ```
   This creates `./session-<runId>/normalized_context.json`, `coverage_plan.json`, `was_test_plan.md`, and `was_test_checklist.md`.
2. Review `instructions` in `normalized_context.json` (if present) and incorporate any user-specified endpoints, roles, or focus areas into `was_test_plan.md`.
3. Consult `resources/obscura_cheat_sheet.md` for Obscura CLI and CDP usage.

### Step 2: Exhaustive Reconnaissance & Endpoint Mapping (Obscura)
Follow `skills/web-recon-and-crawler.md`:
1. Use `obscura fetch <TARGET_URL> --dump html|links|assets --wait-until networkidle2` (add `--allow-private-network` for localhost/RFC1918 targets, `--stealth` for WAF/anti-bot resilience, `--storage-dir ./session-<runId>/obscura_storage` for persistent state).
2. Start `obscura serve --port 9222` (or connect Playwright/Puppeteer via `ws://127.0.0.1:9222`) to crawl SPAs, click interactive elements, intercept all XHR/Fetch/GraphQL network traffic, and inspect response headers.
3. Authenticate if credentials are provided (`skills/auth-and-session-security.md`), then re-crawl **all** authenticated routes and role-restricted views.
4. Populate **every** discovered route, form, and API endpoint into `endpoint_checks` in `./session-<runId>/coverage_plan.json`.

### Step 3: Per-Endpoint & Per-Domain Vulnerability Assessment
Execute **all guides** in `skills/` across **every** discovered endpoint in `coverage_plan.json` (consult `skills/hunt-offensive-mindset.md` throughout):
1. **Input Validation & Injection (`skills/xss-and-injection-testing.md`):** Test every input, query param, upload, and JSON/XML body for XSS/DOM XSS, 12-class SQLi/NoSQLi, SSTI, RCE, LFI, XXE, SSRF, and deserialization.
2. **Auth, Session & Identity (`skills/auth-and-session-security.md`):** Audit cookie flags (`obscura fetch --dump cookies`), 12-class auth bypasses, IDOR/BOLA, BFLA, JWT, OAuth/SAML, ATO/MFA, CSRF, and logout invalidation.
3. **Headers, Cache, Smuggling & Misconfigs (`skills/headers-and-misconfigurations.md`):** Inspect response headers via Obscura CDP, test CORS reflection, cache poisoning, HTTP smuggling, host-header attacks, and `.env`/`.git`/Swagger/source maps.
4. **Business Logic, Races & Modern APIs (`skills/hunt-business-logic-and-races.md`, `skills/hunt-graphql-grpc-and-websockets.md`):** Test numeric/workflow tampering, parallel TOCTOU races, GraphQL/gRPC, and WebSockets.
5. **Framework & AI/LLM Surfaces (`skills/hunt-frameworks-and-ai-apps.md`):** Run targeted checks for detected frameworks (Next.js, Node, Laravel, Spring Boot, ASP.NET) and any AI/RAG endpoints.
6. **Optional Nuclei Pre-Scan:** If available, run `nuclei -u <TARGET_URL> -jsonl -silent -o ./session-<runId>/nuclei_findings.jsonl` and independently verify every hit in Obscura.
7. Update each entry in `endpoint_checks` and `domain_checks` in `coverage_plan.json` with terminal `status` and concrete `evidence`.

### Step 4: False-Positive Elimination & Coverage Gate
1. Confirm real exploitability (check CSP nonces/sanitization, auth boundaries, and impact) and assign a deterministic `universal_vuln_id` (`<vulnerability-type>:<target-host>:<path-or-param>`).
2. Run the mandatory coverage gate before generating output:
   ```bash
   python3 scripts/verify_was_coverage.py ./session-<runId>/coverage_plan.json
   ```
   Do **not** proceed to Step 5 until `verify_was_coverage.py` exits with code `0`.

### Step 5: Report Generation & Schema Validation
1. Save all verified findings to `artifacts/results.json` formatted strictly as `{ "results": [...] }` matching `schema/was_vulnerability_schema.md`.
2. Validate the output:
   ```bash
   python3 scripts/validate_results.py artifacts/results.json
   ```
   Ensure validation exits with code `0` (`[PASSED]`).
