# Shadow, Legacy & Undocumented API Discovery Skill

## Objective

Act as a **Shadow API & Inventory Exposure Specialist**. Systematically discover **deprecated, zombie, staging, and undocumented API versions** across in-scope assets, diff historical and current API specifications, and safely identify **security regressions where legacy endpoints lack the authentication, authorization, or rate-limiting controls enforced by current production APIs**.

---

## Methodology

### Step 1: Identify Versioned APIs & Candidates
Query `session-<session_id>/assets.json` for API hosts, subdomains, and discovered `api` records:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --get-asset <api_subdomain>
```
Look for indicators of multi-version API evolution:
* Path-based versions (`/api/v1/`, `/api/v2/`, `/v1/`, `/beta/`, `/legacy/`).
* Subdomain-based versions (`api-v1.*`, `v1-api.*`, `legacy-api.*`, `internal-api.*`, `staging-api.*`).
* Header-based versions (`X-API-Version: 1`, `Accept: application/vnd.<org>.v1+json`).
* Deprecated routes referenced in frontend JS bundles (`skills/js-analysis.md`) or `robots.txt` / `sitemap.xml`.

---

### Step 2: Enumerate Live & Archived API Versions and Specs
Use `ffuf` (see `tools/ffuf.md`) and Wayback CDX queries (`skills/wayback_analysis.md`) to map the full API version surface:

```bash
mkdir -p session-<session_id>/shadow_api

# 1. Probe version prefixes using ffuf with auto-calibration
cat << 'EOF' > session-<session_id>/shadow_api/versions.txt
v1
v2
v3
v4
alpha
beta
internal
legacy
old
dev
staging
EOF

ffuf -u "https://<api_subdomain>/api/FUZZ/" \
     -w session-<session_id>/shadow_api/versions.txt \
     -ac -mc 200,301,302,401,403,405 -t 15 -p 0.1 \
     -o session-<session_id>/shadow_api/version_scan.json -of json
```

Pull every reachable and archived OpenAPI/Swagger specification:
```bash
# Check historical Swagger/OpenAPI specs in Wayback Machine (respecting size limits)
curl -s --max-time 30 "http://web.archive.org/cdx/search/cdx?url=*.<target_domain>/*swagger*&output=json&fl=original&collapse=urlkey" | jq -r '.[1:][] | .[0]' | sort -u
curl -s --max-time 30 "http://web.archive.org/cdx/search/cdx?url=*.<target_domain>/*openapi*&output=json&fl=original&collapse=urlkey" | jq -r '.[1:][] | .[0]' | sort -u
```
When multiple OpenAPI/Swagger JSON files exist (e.g., `v1` vs `v2`), diff their path inventories to isolate forgotten endpoints:
```bash
jq -r '.paths | keys[]' session-<session_id>/shadow_api/v1_spec.json | sort > session-<session_id>/shadow_api/v1_paths.txt
jq -r '.paths | keys[]' session-<session_id>/shadow_api/v2_spec.json | sort > session-<session_id>/shadow_api/v2_paths.txt
comm -23 session-<session_id>/shadow_api/v1_paths.txt session-<session_id>/shadow_api/v2_paths.txt
```
Verify whether paths unique to the older spec still resolve on the live server (not `404` or SPA soft-404).

---

### Step 3: Check JS Bundles & `robots.txt` for Undocumented Internal Routes
Cross-reference scripts downloaded in `session-<session_id>/js/` for hardcoded calls to legacy or internal routes not exposed in the public UI:
```bash
grep -Eroh "(/api/v[0-9]+/[A-Za-z0-9_/-]+|/_internal/[A-Za-z0-9_/-]+|/internal/[A-Za-z0-9_/-]+|/admin/api/[A-Za-z0-9_/-]+)" session-<session_id>/js/ | sort -u
curl -s "https://<api_subdomain>/robots.txt"
```

---

### Step 4: Behavioral Security Regression Testing (Old vs. Current)
Compare **security-relevant behavior**—not cosmetic JSON shape differences—between legacy/shadow endpoints and their current equivalents:

1. **Authentication & Authorization Bypass Regression**:
   * Send unauthenticated requests (or missing-header requests) to equivalent operations across `/api/v1/...` and `/api/v2/...`:
     ```bash
     curl -s -i "https://<api_subdomain>/api/v1/users/profile"
     curl -s -i "https://<api_subdomain>/api/v2/users/profile"
     ```
   * Confirm whether the legacy version executes the operation and returns real data while the current version properly enforces `401 Unauthorized` / `403 Forbidden`.
2. **Excessive Data / PII Field Leakage Regression**:
   * Inspect whether an older API version returns sensitive fields (internal IDs, email addresses, tokens, password hashes, internal notes) that were redacted in the newer version.
3. **Verify Endpoint Is Not a Static Deprecation Stub or Alias**:
   * Confirm the old endpoint executes actual backend logic rather than returning a static `200 OK` deprecation banner (`"API v1 is deprecated; please upgrade to v2"`).
   * Confirm the old path is not merely an identical proxy alias to `v2` with identical security controls.

---

### Step 5: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings)**:
  * Reachable legacy API versions whose authentication, authorization, and data filtering are identical to the current version (informational inventory context only).
  * Cosmetic response-format differences (renamed JSON keys, pagination style) with no security impact.
  * Endpoints returning `200 OK` with only a static deprecation notice or `410 Gone` / `404 Not Found`.
  * Public read-only catalog/marketing APIs (`v1/products`) that intentionally require no auth across all versions.
* **Report (Confirmed Exposures)**:
  * Legacy or shadow API version (`/api/v1/*`, `legacy-api.*`) allowing unauthenticated access or weaker authorization than the current production API.
  * Forgotten internal/admin/debug API endpoints discovered via archived specs or JS bundles that expose sensitive records or administrative operations.
  * Legacy API endpoints returning unredacted PII, credentials, or internal identifiers that newer API versions properly strip.

---

## End Goal

Deliver validated shadow/legacy API exposure findings that:
1. Document both the legacy/shadow endpoint and its hardened current counterpart (when applicable) to prove the security regression.
2. Provide redacted HTTP request/response evidence confirming the old endpoint executes real sensitive operations or leaks sensitive data.
3. Clearly articulate the unauthorized access or data-exposure impact.

