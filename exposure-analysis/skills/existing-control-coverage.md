# Existing Security Control Coverage Gap Analysis Skill

## Objective

Act as a **Security Posture & Control Coverage Specialist**. Read the organization's baseline in `session-<session_id>/current_security_posture.md` (generated in Step 3) and systematically verify that **every detected security control and policy is consistently enforced across all applicable in-scope assets** in `session-<session_id>/assets.json`. Uncover assets that are missing, exempted from, or bypassing the organization's established protections.

---

## Methodology

### Step 1: Load the Organization Security Posture Baseline
1. Read `session-<session_id>/current_security_posture.md` and list every security control/technology observed for the organization (e.g., WAF, Zero Trust / IAP, CDN & Edge proxy, Email Security, DNS Security, DDoS Protection, Identity / SSO, API Gateway, Cloud Perimeter).
2. Query the full asset inventory from `session-<session_id>/assets.json`:
   ```bash
   python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
   python3 scripts/query_assets.py session-<session_id>/assets.json --list-ips
   python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
   python3 scripts/query_assets.py session-<session_id>/assets.json --technologies
   ```
3. Build a **Control-to-Asset Applicability Matrix** mapping each baseline control to the asset classes where it should apply (e.g., Zero Trust → internal/admin/staging hosts; WAF/CDN → all public web apps; API Gateway → all API endpoints; SPF/DMARC → all mail-capable or root/brand domains).

### Step 2: Check Coverage for Every Observed Control Category
For each control present in `session-<session_id>/current_security_posture.md`, test **all** applicable assets and flag inconsistencies:

1. **Zero Trust / ZTNA / IAP Coverage:**
   * If `current_security_posture.md` shows Cloudflare Access, Google IAP, Zscaler, Teleport, or corporate ZTNA on core internal/admin apps, verify that **all** internal, staging, dev, CI/CD, observability, and admin subdomains enforce the same gateway.
   * Flag any internal/admin/staging asset that serves a native login or unauthenticated UI instead of the Zero Trust redirect, or accepts direct origin IP requests bypassing the ZTNA edge.
2. **WAF, CDN & DDoS Edge Coverage:**
   * If the organization uses a WAF/CDN/scrubbing edge (e.g., Cloudflare, Akamai, AWS WAF/CloudFront, Imperva, F5), check that every public `web_server` and `subdomain` routes through that edge (CNAME/ASN/headers).
   * Flag shadow/legacy subdomains, direct origin IPs (`port` 80/443/8080/8443 open to `0.0.0.0/0`), or alternate hostnames that expose the backend application directly without WAF/DDoS protection.
3. **Identity & Enterprise SSO Coverage:**
   * If the organization standardizes on SAML/OIDC SSO (e.g., Okta, Microsoft Entra ID, Auth0, Ping), verify that authenticated portals and dashboards enforce SSO rather than falling back to local/default username-password logins or unauthenticated access.
4. **API Gateway, Auth & Rate-Limiting Coverage:**
   * If production APIs sit behind an API gateway (e.g., Kong, Apigee, AWS API Gateway) with token auth and rate limiting, check all `api` records and `api.*` / `*-api.*` / legacy versioned subdomains (`/v1/`, `/internal-api/`) for endpoints that bypass the gateway or lack auth/rate-limiting headers.
5. **Email Security Coverage (SPF / DKIM / DMARC):**
   * If the primary domain enforces `p=reject` or `p=quarantine` DMARC and strict SPF, inspect all sibling/brand/acquired domains and mail-sending subdomains in `assets.json` for missing DMARC, `p=none`, or permissive `+all`/`~all` SPF records that enable spoofing.
6. **DNS & Protective DNS Coverage:**
   * If primary domains use a hardened/protective DNS provider or DNSSEC, check all domains and delegated subdomains for inconsistent nameservers, missing DNSSEC where siblings enforce it, or dangling delegations.
7. **Cloud & Network Segmentation Consistency:**
   * Compare cloud/ASN placement and exposed ports across assets. Flag standalone public IPs, unmanaged cloud endpoints, or database/management ports exposed directly when peer environments sit behind private/edge controls.

### Step 3: Validate Real-World Impact (Non-Destructive)
For each candidate coverage gap:
1. Probe the asset minimally (`scripts/probe_asset.py`, `curl -I`, `dig`, or `Host:` header check against a suspected origin IP) to confirm the control is genuinely absent or bypassed.
2. Confirm the gap creates a demonstrable security consequence (e.g., unauthenticated access to an internal tool, direct origin bypass of WAF/Zero Trust, spoofable corporate domain, or unprotected sensitive API).
3. Stop testing that finding immediately once boundary violation is proven.

### Step 4: Non-Findings vs. Real Exposures
Follow `resources/finding_Validation_example.md` and `schema/output_rules.md`:

* **Reject (Non-Findings):**
  * Public marketing, documentation, or customer-facing pages intentionally not placed behind Zero Trust/SSO.
  * Subdomains that have no MX/mail purpose and intentionally publish a restrictive `v=spf1 -all` + `v=DMARC1; p=reject` or are parked/NXDOMAIN.
  * Direct IP probes that return `403`, `404`, `502`, timeout, or enforce mTLS/IP allowlisting.
  * Purely theoretical "missing WAF" complaints on static brochure sites with no sensitive functionality or bypassable origin.
* **Report (Confirmed Exposures):**
  * Internal, staging, or administrative services reachable without the organization's established Zero Trust / SSO control.
  * Direct origin IP or unmanaged subdomain serving a protected application while bypassing the organization's WAF / CDN / Zero Trust edge.
  * Legacy or shadow APIs bypassing the organization's API gateway authentication controls.
  * Active corporate/brand domains missing the organization's enforced DMARC/SPF protections where spoofing risk is demonstrable.

---

## End Goal

Ensure **no asset falls through the cracks** of the organization's existing security architecture by delivering validated, evidence-backed findings where established controls (Zero Trust, WAF/CDN, SSO, API Gateway, Email/DNS security) are missing, misconfigured, or bypassable on specific assets.
