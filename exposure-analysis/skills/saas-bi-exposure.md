# SaaS, BI & Internal Collaboration Exposure Skill

## Objective

Act as a **SaaS & Internal Workspace Exposure Specialist**. Systematically identify and non-destructively validate **publicly accessible Business Intelligence (BI) dashboards, internal workflow/low-code tools, and misconfigured SaaS collaboration portals** linked to in-scope assets.

---

## Methodology

### Step 1: Identify All BI, Workflow & SaaS Web Surfaces
Query `session-<session_id>/assets.json` for all subdomains, `web_server` records, open ports, and technologies (checking all live HTTP/HTTPS listeners, not just hostname keywords, and escalating any empty/default-credential login bypasses to `critical`):
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --type web_server
python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
python3 scripts/query_assets.py session-<session_id>/assets.json --technologies
```

| Category | Target Hostname / Tech Patterns | Typical Ports |
|---|---|---|
| **BI & Analytics** | `bi.*`, `analytics.*`, `metabase.*`, `superset.*`, `redash.*`, `tableau.*`, `looker.*`, `kibana.*`, `grafana.*` | `443`, `3000`, `5601`, `8088`, `8080` |
| **Workflow & Low-Code** | `n8n.*`, `airflow.*`, `retool.*`, `appsmith.*`, `temporal.*`, `prefect.*`, `dagster.*` | `443`, `5678`, `8080`, `8233` |
| **Collaboration & Ticketing** | `jira.*`, `confluence.*`, `wiki.*`, `docs.*`, `support.*`, `help.*`, `status.*`, `notion.*` | `443`, `8090` |

### Step 2: Probe BI & Analytics Dashboards
Check discovered BI hosts for unauthenticated access, anonymous viewer roles, or public embed/API endpoints:
```bash
# Metabase
curl -s https://<host>/api/session/properties
curl -s https://<host>/api/dashboard

# Grafana
curl -s https://<host>/api/health
curl -s https://<host>/api/search

# Apache Superset
curl -s https://<host>/api/v1/chart/
curl -s https://<host>/api/v1/dashboard/

# Kibana
curl -s https://<host>/api/status
curl -s "https://<host>/api/saved_objects/_find?type=dashboard"
```
* **Confirmation**: HTTP `200 OK` returning internal dashboard titles, SQL query definitions, datasource names, or chart data without authentication.

### Step 3: Probe Workflow Automation & Low-Code Platforms
Check workflow orchestrators and internal app builders for missing authentication:
* **Apache Airflow:** Probe `/api/v1/dags`, `/home`, `/admin/` for unauthenticated DAG visibility or trigger access.
* **n8n / Temporal / Prefect:** Probe `/rest/workflows`, `/api/v1/namespaces`, or `/api/health` to confirm if workflow definitions or execution histories are publicly readable.
* **Retool / Appsmith:** Check if internal-only tools load without SSO/login or expose public app schemas.

### Step 4: Check Collaboration & Knowledge Base Visibility
For corporate `jira.*`, `confluence.*`, `wiki.*`, or `support.*` portals:
1. Check whether anonymous browsing is enabled on internal spaces (`/wiki/rest/api/space`, `/rest/api/2/project`, `/rest/api/2/search`).
2. Check if internal status pages (`status.*`) expose internal hostnames, private IP addresses, or stack traces in incident updates.
3. **Safety Rule:** Only inspect top-level space/project metadata to confirm unauthorized visibility—never bulk-download internal documents or attachments.

### Step 5: Non-Findings vs. Real Exposures
Follow `resources/finding_Validation_example.md` and `schema/output_rules.md`:

* **Reject (Non-Findings):**
  * Intentionally public customer help centers, public product documentation, or public status pages containing no internal secrets or private infrastructure details.
  * BI/workflow portals that redirect to corporate SSO (`302`) or return `401 Unauthorized` / `403 Forbidden` on API endpoints.
* **Report (Confirmed Exposures):**
  * Unauthenticated BI dashboards (Metabase, Superset, Grafana, Kibana, Redash) exposing internal metrics, datasources, or queries.
  * Unauthenticated workflow/orchestration UIs (Airflow, n8n, Temporal) exposing DAGs, workflows, or execution logs.
  * Corporate Jira/Confluence/Wiki instances permitting anonymous access to internal projects or spaces.

---

## End Goal

Deliver validated findings where internal BI platforms, workflow orchestrators, or SaaS collaboration spaces are inadvertently exposed to the public internet without authentication.
