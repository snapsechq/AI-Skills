# Leaked Files & Sensitive Artifact Discovery Skill

## Objective

Act as a **Sensitive File & Artifact Exposure Specialist**. Systematically use **`ffuf`** (see `tools/ffuf.md`) across in-scope web assets, portals, and detected technology stacks to discover **exposed environment/configuration files, version control metadata, backup archives, database dumps, and sensitive debug or build artifacts**.

---

## Methodology

### Step 1: Asset, Portal & Technology Enumeration
Extract all in-scope subdomains, live web endpoints, and detected technologies from `checklist.md` and `session-<session_id>/assets.json`:
```bash
# List all in-scope subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains

# List detected technologies across the attack surface
python3 scripts/query_assets.py session-<session_id>/assets.json --technologies

# Inspect specific asset details (ports, headers, banners, tech stack)
python3 scripts/query_assets.py session-<session_id>/assets.json --get-asset <subdomain>
```
Identify every target that hosts:
* A **web portal** (admin, staging, dev, CI/CD, API gateway, login, or management UI).
* A **fingerprinted technology stack** (e.g., WordPress, Laravel, Django, Node.js/Next.js, Spring Boot, ASP.NET, Nginx, Apache).

---

### Step 2: Construct a Context-Relevant Wordlist
**Core Rule**: Never rely solely on a generic wordlist. Whenever you encounter a **portal** or **relevant technology**, dynamically construct a targeted wordlist in `session-<session_id>/ffuf/` tailored to that asset before running `ffuf`.

```bash
mkdir -p session-<session_id>/ffuf
```

Assemble the target wordlist (`session-<session_id>/ffuf/<subdomain>_wordlist.txt`) by combining the applicable tiers below:

#### 1. Universal High-Impact Leak Paths (Always Include)
```text
.env
.env.local
.env.prod
.env.production
.env.staging
.env.backup
.env.bak
.env.old
.git/HEAD
.git/config
.git/index
.gitignore
.svn/entries
.svn/wc.db
.hg/requires
.DS_Store
.htaccess
.htpasswd
.npmrc
.docker/config.json
.aws/credentials
docker-compose.yml
docker-compose.override.yml
Dockerfile
terraform.tfstate
terraform.tfvars
secrets.json
config.json
config.yaml
config.yml
backup.zip
backup.tar.gz
backup.sql
dump.sql
db.sql
database.sql
users.json
users.csv
error.log
debug.log
```

#### 2. Dynamic Target-Specific Backup & Archive Names
Derive archive and backup candidates directly from the target's domain, subdomain, and application name (e.g., for `app.example.com`, include `example`, `app`, `app.example.com`, `www`, `site`, `html`, `public`, `src`, `db`):
```text
<subdomain>.zip
<domain>.zip
<domain>.tar.gz
<org_name>_backup.zip
<org_name>.sql
www.zip
site.tar.gz
html.zip
src.zip
source.tar.gz
release.zip
```

#### 3. Portal & Technology-Specific Wordlist Matrix
When a portal or technology is detected (via `query_assets.py`, response headers, or prior skills like `exposed-panels.md` and `technology-specific-recon.md`), append its stack-specific paths:

| Detected Portal / Tech | Tailored Paths to Add to Wordlist |
|---|---|
| **WordPress / PHP** | `wp-config.php~`, `wp-config.php.bak`, `wp-config.php.save`, `wp-config.php.swp`, `.wp-config.php.swp`, `wp-config.txt`, `wp-content/debug.log`, `phpinfo.php`, `info.php`, `test.php`, `composer.json`, `composer.lock`, `.user.ini` |
| **Laravel / Symfony** | `.env`, `.env.example`, `storage/logs/laravel.log`, `storage/framework/sessions/`, `_ignition/health-check`, `_profiler/open`, `app/config/parameters.yml` |
| **Node.js / Next.js / React / Vite** | `.env`, `.env.local`, `.env.production`, `package.json`, `package-lock.json`, `yarn.lock`, `tsconfig.json`, `next.config.js`, `server.js.map`, `.next/BUILD_ID`, `config.js` |
| **Python / Django / Flask** | `.env`, `settings.py`, `local_settings.py`, `requirements.txt`, `Pipfile`, `Pipfile.lock`, `pyproject.toml`, `db.sqlite3`, `app.py`, `config.py` |
| **Java / Spring Boot / Tomcat** | `application.properties`, `application.yml`, `application-prod.yml`, `application-dev.yml`, `WEB-INF/web.xml`, `META-INF/MANIFEST.MF`, `actuator/env`, `actuator/heapdump`, `actuator/configprops`, `heapdump` |
| **ASP.NET / IIS** | `web.config`, `Web.config.bak`, `web.config.old`, `appsettings.json`, `appsettings.Development.json`, `appsettings.Production.json`, `elmah.axd`, `trace.axd` |
| **Ruby on Rails** | `config/database.yml`, `config/secrets.yml`, `config/master.key`, `config/credentials.yml.enc`, `Gemfile`, `Gemfile.lock`, `log/production.log` |
| **DevOps / Cloud / CI/CD Portals** | `Jenkinsfile`, `.gitlab-ci.yml`, `.github/workflows/`, `kubeconfig`, `.kube/config`, `terraform.tfstate`, `terraform.tfstate.backup`, `ansible.cfg`, `vault.yml`, `nginx.conf`, `server-status`, `server-info` |
| **Admin / API / Data Portals** | `swagger.json`, `openapi.json`, `openapi.yaml`, `postman_collection.json`, `api-docs`, `export.csv`, `export.json`, `audit.log`, `access.log`, `robots.txt` |

---

### Step 3: Execute `ffuf` with Auto-Calibration & Response Capture
Run `ffuf` against each target origin using the constructed wordlist, enabling auto-calibration (`-ac`) to eliminate boilerplate soft-404 responses and saving structured JSON output to inspect every hit:

```bash
# Primary ffuf scan with auto-calibration, throttling, and JSON output
ffuf -u "https://<subdomain>/FUZZ" \
     -w session-<session_id>/ffuf/<subdomain>_wordlist.txt \
     -ac \
     -mc 200,206,301,302,401,403 \
     -t 15 -p 0.1 \
     -H "User-Agent: ASM-Validation-Agent/1.0" \
     -o session-<session_id>/ffuf/<subdomain>_results.json \
     -of json
```

#### Targeted Follow-Up Scans with `ffuf`
1. **Portal Subpath Fuzzing**: If a portal lives under a sub-path (e.g., `/admin/`, `/portal/`, `/api/`, `/app/`), run `ffuf` directly inside that base path:
   ```bash
   ffuf -u "https://<subdomain>/<portal_path>/FUZZ" \
        -w session-<session_id>/ffuf/<subdomain>_wordlist.txt \
        -ac -t 15 -p 0.1 \
        -o session-<session_id>/ffuf/<subdomain>_portal_results.json -of json
   ```
2. **Backup Extension Fuzzing (`-e`)**: When a live configuration or entry-point file is known (e.g., `config`, `wp-config.php`, `web.config`, `settings`, `index.php`, `app`), use `ffuf` with `-e` to test editor swap and backup extensions:
   ```bash
   ffuf -u "https://<subdomain>/FUZZ" \
        -w session-<session_id>/ffuf/<subdomain>_basefiles.txt \
        -e .bak,.old,.orig,.save,.swp,.swo,.tmp,.copy,.dist,~,.zip,.tar.gz \
        -ac -mc 200 -t 15 -p 0.1 \
        -o session-<session_id>/ffuf/<subdomain>_ext_results.json -of json
   ```
3. **Response-Content Filtering (`-mr` / `-fs` / `-fw`)**: If the server returns uniform `HTTP 200` SPA shells or custom error pages that bypass `-ac`, inspect the baseline response size/word count and filter them out (`-fs <bytes>` or `-fw <words>`), or match known file signatures directly with `-mr`:
   ```bash
   # Example: Filter out a 4,242-byte SPA fallback or match specific file indicators
   ffuf -u "https://<subdomain>/FUZZ" \
        -w session-<session_id>/ffuf/<subdomain>_wordlist.txt \
        -fs 4242 -mc 200 -t 15 -p 0.1
   ```
4. **Virtual Host / Alternate Origin Fuzzing (If Applicable)**: If an IP hosts multiple portals or unlinked internal apps, fuzz `Host: FUZZ.<domain>` using `ffuf -ac` before running path discovery on newly discovered vhosts.

* **Rate-Limit & Fragile Target Rule**: If `ffuf` reports `429 Too Many Requests` or `503` spikes, immediately lower concurrency and increase delay (e.g., `-t 5 -p 0.5`).

---

### Step 4: Inspect `ffuf` Responses & Safely Validate Leaks
Never treat an `ffuf` `HTTP 200` status code alone as proof of a leak. Inspect the `ffuf` JSON results and verify the actual response body safely:

1. **Parse `ffuf` Hits**:
   ```bash
   jq -r '.results[] | "\(.status)\t\(.length)\t\(.words)\t\(.url)"' session-<session_id>/ffuf/<subdomain>_results.json
   ```
2. **Verify Genuine File Content (Non-Destructively)**:
   * **Verify via `ffuf -mr` or 1KB Byte-Range Check**: Confirm expected file structure using `ffuf -mr "<signature>"` or a minimal read (`curl -s -r 0-1024 "https://<subdomain>/<hit>" | head -c 512`):
     * `.git/HEAD` -> Must contain `ref: refs/heads/` (not HTML).
     * `.env` / `appsettings.json` -> Must contain actual `KEY=VALUE` pairs or configuration keys (`DB_PASSWORD`, `APP_KEY`, `AWS_SECRET`, `ConnectionStrings`).
     * `wp-config.php.bak` / `settings.py` -> Must expose raw source (`DB_NAME`, `DB_PASSWORD`, `SECRET_KEY`), not an executed blank page.
     * `.sql` / `.zip` / `.tar.gz` -> Must match SQL statements (`CREATE TABLE`, `INSERT INTO`) or archive magic bytes (`PK\x03\x04`, `\x1f\x8b\x08`) and non-HTML `Content-Type`.
     * `terraform.tfstate` -> Must contain valid Terraform state JSON (`"version"`, `"resources"`, `"outputs"`).
3. **Safety & Redaction Rules**:
   * **Never download entire large dumps, `.git` repositories, or backup archives.** Confirming existence and structure from the first 1KB (or `ffuf` match metrics) is sufficient proof.
   * **Redact sensitive secret values** in logs and final finding evidence.
   * **Stop testing immediately** once the file leak and security impact are verified.

---

### Step 5: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings)**:
  * **SPA Soft-404s / Catch-Alls**: Any `ffuf` `HTTP 200` match that returns the standard `index.html` application shell (`<div id="root">`) or generic marketing/error HTML with identical length/word counts.
  * **Blocked / Protected Paths**: `401 Unauthorized` or `403 Forbidden` responses on `.git/`, `.htaccess`, or `/admin` without any bypass or content leakage.
  * **Public / Non-Sensitive Files**: `robots.txt` (unless leaking sensitive hidden admin routes), `sitemap.xml`, `favicon.ico`, empty `0`-byte files, or `.env.example` / `package.json` templates containing only public defaults and zero secrets or internal topology.
  * **Unverified `ffuf` Hits**: Reporting a path solely because `ffuf` returned `200` without verifying the response body actually contains the sensitive artifact.
* **Report (Confirmed Exposures)**:
  * Accessible `.env`, `wp-config.php.bak`, `web.config`, `appsettings.json`, or `terraform.tfstate` exposing credentials, API keys, database connection strings, or private infrastructure state.
  * Accessible `.git/HEAD` and `.git/config` / `.svn/wc.db` allowing source code reconstruction.
  * Live, downloadable backup archives (`.zip`, `.tar.gz`, `.bak`) or database dumps (`.sql`, `.sqlite3`) verified via magic bytes / SQL headers.
  * Exposed application debug logs (`laravel.log`, `debug.log`, `elmah.axd`) or Spring Boot `/actuator/env` / `/actuator/heapdump` endpoints leaking credentials, tokens, or internal paths.

---

## End Goal

Deliver validated, `ffuf`-discovered findings for leaked files and sensitive artifacts that:
1. Document the portal or technology context used to construct the targeted wordlist.
2. Provide the exact live URL, `ffuf` response metadata (status, content length, `Content-Type`), and redacted proof of actual file contents.
3. Prove high-confidence real-world security impact (credential disclosure, source code exposure, or database/backup leakage) without downloading bulk sensitive data.

