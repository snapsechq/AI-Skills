# Identity, SSO & OAuth/SAML Misconfiguration Skill

## Objective

Act as an **Identity & Access Boundary Specialist**. Systematically inspect authentication endpoints, SSO integrations, and self-service portals across in-scope assets to uncover **open registration on internal/B2B portals, exposed SAML/OIDC metadata leaking internal infrastructure, OAuth/SSO misconfigurations, and exposed directory/LDAP interfaces**.

---

## Methodology

### Step 1: Identify All Authentication & Identity Endpoints
Query `session-<session_id>/assets.json` for all subdomains, `web_server` records, technologies, and ports (do not limit checks to `sso.*`/`auth.*` keywords—inspect all live HTTP/HTTPS listeners and `existing_exposures.json` Web UIs):
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --type web_server
python3 scripts/query_assets.py session-<session_id>/assets.json --technologies
python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
```
Prioritize identity-related hostnames and ports, while ensuring every live web listener is checked for login pages accepting empty/default credentials (which escalate severity to `critical`):
* Subdomains: `sso.*`, `auth.*`, `login.*`, `id.*`, `iam.*`, `oauth.*`, `adfs.*`, `keycloak.*`, `accounts.*`
* Ports: `389` (LDAP), `636` (LDAPS), `8080`/`8443` (Keycloak/CAS/IdP)

### Step 2: Inspect OIDC & SAML Metadata Endpoints
Probe standard identity discovery endpoints on web and auth hosts:
```bash
curl -s https://<host>/.well-known/openid-configuration
curl -s https://<host>/.well-known/oauth-authorization-server
curl -s https://<host>/FederationMetadata/2007-06/FederationMetadata.xml
curl -s https://<host>/saml/metadata
curl -s https://<host>/auth/realms/master/.well-known/openid-configuration
```
Check the responses for:
* Exposed internal-only URLs, internal service hostnames, or staging realm names.
* Overly permissive grant types (`implicit`, `password`) or misconfigured `registration_endpoint` advertised publicly.

### Step 3: Test for Unauthorized Self-Registration & Invite Flows
On internal, B2B, or employee-facing portals (`admin.*`, `portal.*`, `git.*`, `jira.*`, `grafana.*`, `keycloak.*`):
1. Check common registration/invite paths: `/register`, `/signup`, `/users/sign_up`, `/auth/realms/<realm>/login-actions/registration`, `/invite`.
2. **Non-Destructive Verification:** Confirm whether an unauthenticated external user can reach an active sign-up form or API registration endpoint without an invite token or domain restriction.
3. **Safety Rule:** Do **not** create persistent test accounts on production systems unless strictly required and authorized; observing an unrestricted registration form/endpoint or `registration_allowed` config is sufficient evidence.

### Step 4: Check OAuth Redirect & SSO Fallback Weaknesses
1. **OAuth `redirect_uri` Validation (Read-Only Observation):** Inspect authorization links (`response_type=code` or `token`) to see if `redirect_uri` points to an unclaimed/dangling subdomain or HTTP endpoint.
2. **SSO Fallback / Bypass:** Where corporate SSO (Okta, Entra ID, Google) is present, check whether legacy local login endpoints (`/login/local`, `/admin/login?local=1`) remain enabled without MFA.
3. **Exposed Directory Services:** For open `389/tcp` (LDAP) or `636/tcp` (LDAPS), verify whether anonymous bind is permitted (`ldapsearch -x -H ldap://<ip> -b "" -s base`), without dumping user directories.

### Step 5: Non-Findings vs. Real Exposures
Follow `resources/finding_Validation_example.md` and `schema/output_rules.md`:

* **Reject (Non-Findings):**
  * Intentionally public consumer sign-up pages (e.g., e-commerce or public SaaS marketing registration).
  * Standard public OIDC discovery documents (`.well-known/openid-configuration`) on public customer-facing IdPs that contain no internal hostnames, secrets, or insecure flows.
  * LDAP ports that reject anonymous binds or are firewalled/unreachable.
* **Report (Confirmed Exposures):**
  * Open self-registration on internal corporate tools, B2B portals, or employee SSO realms.
  * Exposed Keycloak master admin console or unauthenticated IdP management APIs.
  * Anonymous LDAP bind enabled on an internet-facing server exposing directory schema/naming contexts.
  * OAuth/SAML configurations referencing dangling/takeover-prone callback domains or insecure plaintext callbacks.

---

## End Goal

Deliver validated, non-destructive findings exposing broken identity boundaries, unauthorized self-registration on internal portals, and insecure SSO/directory configurations.
