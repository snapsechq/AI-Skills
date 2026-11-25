# CI/CD, Artifact & Container Registry Exposure Skill

## Objective

Act as a **DevOps & Supply-Chain Exposure Specialist**. Systematically discover and non-destructively validate **unauthenticated container registries, exposed package/artifact repositories, self-hosted Git/CI servers with open registration or public internal repositories, and exposed build/runner endpoints** across in-scope assets.

---

## Methodology

### Step 1: Identify DevOps, Registry & Git Candidates
Query `session-<session_id>/assets.json` for subdomains, open ports, and technologies associated with CI/CD and artifact storage:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
python3 scripts/query_assets.py session-<session_id>/assets.json --technologies
```

| Category | Common Subdomain / Host Patterns | Typical Ports |
|---|---|---|
| **Container Registries** | `registry.*`, `docker.*`, `harbor.*`, `cr.*`, `oci.*` | `443`, `5000`, `8443` |
| **Artifact / Package Repos** | `nexus.*`, `artifactory.*`, `repo.*`, `maven.*`, `npm.*`, `pypi.*`, `packages.*` | `443`, `4873`, `8081`, `8082` |
| **Self-Hosted Git** | `git.*`, `gitlab.*`, `gitea.*`, `bitbucket.*`, `stash.*`, `code.*` | `443`, `3000`, `7990`, `8443` |
| **CI/CD & Build Runners** | `jenkins.*`, `ci.*`, `build.*`, `teamcity.*`, `drone.*`, `bamboo.*`, `buildkite.*`, `runner.*` | `443`, `8080`, `8111`, `8443` |

### Step 2: Probe Container Registries (Docker Registry v2 / Harbor)
Check candidate registry endpoints for unauthenticated catalog listing and image manifest access:
```bash
# Check Docker Registry v2 API and catalog listing
curl -s -i https://<registry_host>/v2/
curl -s -i https://<registry_host>/v2/_catalog?n=20

# Check Harbor public projects & systeminfo
curl -s https://<registry_host>/api/v2.0/systeminfo
curl -s "https://<registry_host>/api/v2.0/projects?public=true&page_size=20"
```
* **Confirmation**: HTTP `200 OK` returning internal repository names (`{"repositories":[...]}`) without `WWW-Authenticate` or credentials confirms an **Unauthenticated Container Registry Exposure**.
* **Safety Rule**: Never pull full image layers or attempt to push/overwrite tags. Listing `/v2/_catalog` or project metadata is sufficient proof.

### Step 3: Probe Package & Artifact Repositories (Nexus / Artifactory / Verdaccio)
Check for anonymous browse, search, or unauthenticated repository listing:
```bash
# Sonatype Nexus 3
curl -s "https://<host>/service/rest/v1/repositories"
curl -s "https://<host>/service/rest/v1/components?repository=maven-releases"

# JFrog Artifactory
curl -s "https://<host>/artifactory/api/system/ping"
curl -s "https://<host>/artifactory/api/repositories"

# Verdaccio (private npm)
curl -s "https://<host>/-/all"
```
* **Confirmation**: Exposure of private/internal package names, internal build artifacts, or anonymous upload capability.

### Step 4: Probe Self-Hosted Git & CI/CD Servers
1. **Self-Hosted Git (GitLab / Gitea / Bitbucket):**
   * Check `/explore/projects`, `/api/v4/projects?visibility=public`, or `/api/v1/repos/search` for accidentally public internal repositories.
   * Check `/users/sign_up` or `/user/sign_up` to determine whether **open public self-registration** is enabled on an internal corporate Git server.
2. **CI/CD Servers (Jenkins / TeamCity / Drone):**
   * Check `/api/json`, `/login`, `/script` (Jenkins Script Console), `/asynchPeople/`, and `/guestAuth/app/rest/projects` (TeamCity).
   * If a login page is present, run `scripts/test_admin_auth.py` only with non-destructive default credential checks where appropriate; stop immediately on first valid match.

### Step 5: Non-Findings vs. Real Exposures
Follow `resources/finding_Validation_example.md` and `schema/output_rules.md`:

* **Reject (Non-Findings):**
  * Registry `/v2/` returning `401 Unauthorized` with `WWW-Authenticate: Bearer ...` and `/v2/_catalog` returning `401`/`403`.
  * Intentionally public open-source mirrors or public OSS GitHub/GitLab repositories containing no internal proprietary code or secrets.
  * Login pages that strictly enforce SSO/MFA with no unauthenticated APIs or open registration.
* **Report (Confirmed Exposures):**
  * Unauthenticated `/v2/_catalog` or Harbor/Nexus/Artifactory APIs exposing private internal container images or proprietary packages.
  * Self-hosted corporate Git instances with open self-registration enabled or internal repositories exposed publicly.
  * Unauthenticated CI/CD consoles, build logs, or runner endpoints exposing environment variables, build secrets, or execution capabilities.

---

## End Goal

Deliver high-confidence, non-destructively validated findings for exposed CI/CD pipelines, artifact repositories, container registries, and self-hosted Git servers that risk source code disclosure or software supply-chain compromise.
