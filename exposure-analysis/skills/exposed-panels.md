# Exposed Administrative Panels & Management Interfaces Skill

## Objective

Act as an **Administrative Panel & Interface Specialist**. Systematically discover, probe, and validate publicly accessible administrative panels, orchestration dashboards, DevOps pipelines, database managers, and sensitive internal management portals.

---

## Methodology

### Step 1: Extract All HTTP/HTTPS Assets & Role Heuristics
Extract **all** in-scope subdomains, IPs, open web ports, and `web_server` assets from `session-<session_id>/coverage_plan.json` / `assets.json` (do **not** restrict testing only to hostname keywords—generic hostnames and raw IP:port listeners frequently host admin portals):
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --type web_server
```
Prioritize hostnames whose names indicate administrative, infrastructure, or internal management roles, while still checking **all** remaining live HTTP/HTTPS listeners:

| Category | High-Risk Subdomain Keywords |
|---|---|
| **Generic Admin** | `admin.*`, `panel.*`, `dashboard.*`, `manage.*`, `console.*`, `portal.*`, `control.*` |
| **DevOps & CI/CD** | `jenkins.*`, `gitlab.*`, `git.*`, `argocd.*`, `airflow.*`, `teamcity.*`, `bamboo.*`, `nexus.*` |
| **Monitoring & Telemetry** | `grafana.*`, `kibana.*`, `prometheus.*`, `jaeger.*`, `zabbix.*`, `nagios.*`, `datadog.*` |
| **Containers & Orchestration**| `k8s.*`, `kube.*`, `portainer.*`, `rancher.*`, `nomad.*`, `consul.*`, `swarm.*` |
| **Databases & Messaging** | `phpmyadmin.*`, `pma.*`, `pgadmin.*`, `rabbitmq.*`, `activemq.*`, `kafka.*`, `redis.*` |
| **Hosting & Hypervisors** | `cpanel.*`, `whm.*`, `plesk.*`, `webmin.*`, `proxmox.*`, `esxi.*`, `vcenter.*` |
| **Pre-Production Environments**| `stage-admin.*`, `dev-panel.*`, `qa-portal.*`, `internal-tools.*` |

### Step 2: Port & Protocol Correlation
Administrative interfaces frequently run on non-standard ports. Query correlated ports for each target:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --get-asset <subdomain>
```
* **Common Admin Ports**:
  * Monitoring / Metrics: `3000` (Grafana), `5601` (Kibana), `9090` (Prometheus)
  * Containers & DevOps: `8080`, `8443`, `8888`, `9000` (Portainer), `8006` (Proxmox)
  * Message Brokers: `15672` (RabbitMQ Management), `8161` (ActiveMQ)
  * Web Hosting: `2083` / `2087` (cPanel / WHM), `8443` (Plesk), `10000` (Webmin)
* Test both **HTTPS** and **HTTP** schemes across all open web listener ports.

### Step 3: Targeted Admin Path Probing
Even on standard hostnames, probe for hidden or unlinked administrative endpoints using `scripts/probe_asset.py`:
```bash
python3 scripts/probe_asset.py https://<subdomain>
```
Check targeted paths based on detected technologies:
* **Framework & CMS Admin**: `/admin`, `/admin/login`, `/administrator`, `/wp-admin`, `/wp-login.php`, `/user/login` (Drupal), `/strapi/admin`, `/ghost`
* **Application Management**: `/dashboard`, `/console`, `/manager/html` (Apache Tomcat), `/management`
* **Database Web Managers**: `/phpmyadmin/`, `/pma/`, `/pgadmin4/`, `/adminer.php`
* **API Documentation & Introspection**: `/swagger-ui.html`, `/swagger/index.html`, `/v2/api-docs`, `/openapi.json`, `/actuator`, `/actuator/env`

### Step 4: Access Boundary & Authentication Evaluation
For every discovered panel (including Web UIs correlated with `existing_exposures.json`), evaluate the security boundary:
1. **Check for Unauthenticated Access (Critical):**
   * Does the dashboard load directly without requesting authentication?
   * *Examples*: Unauthenticated Kubernetes Dashboard, Grafana with anonymous admin role enabled, open Prometheus query console, or unprotected Spring Boot Actuator endpoints.
2. **Check for Empty / Blank Credentials & Default Credentials (Critical):**
   * If a login form is present, first verify whether submitting **empty/blank credentials** (e.g., clicking Login with no username or password, or a blank password) grants authenticated access.
   * Next, verify whether known default/factory credentials are accepted, stopping immediately once a valid login is proven. Never modify settings or production state.
   * **Post-Auth Inspection & Escalation:** If empty or default credentials succeed, inspect the immediate landing view (read-only) for exposed sensitive data (e.g., FTP credentials, database credentials, API keys; redact live secrets in output). Raise both any matching existing exposure in `existing_exposures.json` and any newly discovered findings to **`critical`** severity.
3. **Verify Zero Trust / Network Isolation (High / Medium):**
   * Determine if an internal infrastructure tool (Jenkins, ArgoCD, RabbitMQ) is exposed directly to the public internet rather than restricted behind corporate SSO (Okta, Google IAP) or a VPN.

### Step 5: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings)**:
  * Public consumer/customer authentication portals (e.g., customer sign-in on `shop.example.com/login` or `app.example.com/login`).
  * Admin panels properly protected behind MFA or corporate Zero Trust (Cloudflare Access, Okta, Azure AD).
  * Standard 401 Unauthorized / 403 Forbidden responses with no information leakage or functional bypass.
* **Report (Confirmed Exposures)**:
  * Any administrative or orchestration panel accessible with **no authentication**.
  * Administrative portals functional with **default or factory credentials** (`admin:admin`, `guest:guest`).
  * Privileged infrastructure panels (cPanel, Proxmox, Webmin, Kubernetes, RabbitMQ) exposed publicly without IP whitelisting or corporate identity proxies.

---

## End Goal

Deliver confirmed findings for exposed administrative interfaces that:
1. Allow unauthenticated or weakly authenticated administrative control over systems.
2. Expose internal business logic, telemetry, or deployment pipelines to the public internet.
3. Violate access control boundaries with clear, reproducible evidence.
