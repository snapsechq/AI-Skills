# TLS, Certificate & Network-Layer Security Skill

## Objective

Act as a **TLS, Certificate & Network Security Specialist**. Systematically analyze `certificate`, `subdomain`, and `dns` assets to identify **expired or weakly configured TLS services on sensitive endpoints, plaintext authentication portals, internal hostname disclosures in certificates, DNS zone transfer (`AXFR`) leaks, and mTLS edge-header bypasses**—while strictly filtering out non-actionable hygiene noise.

---

## Methodology

### Step 1: Query Certificate, Subdomain & DNS Assets
Extract certificate records, web listeners, and DNS entries from `session-<session_id>/assets.json`:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --get-asset <subdomain>
```
Inspect `certificate` asset properties (`certificate_common_name`, `certificate_valid_to`, `certificate_is_expired`, `certificate_tls_version`) and port `80`/`443` listeners across the target inventory.

---

### Step 2: Certificate Hygiene, SAN Disclosure & TLS Protocol Audit
For production web endpoints, login portals, and APIs:

1. **Certificate Expiry, Chain & SAN Inspection**:
   ```bash
   echo | openssl s_client -connect <subdomain>:443 -servername <subdomain> 2>/dev/null \
     | openssl x509 -noout -dates -subject -issuer -ext subjectAltName
   ```
   * Flag **expired certificates**, **untrusted/self-signed certificates on production external portals**, and **Subject Alternative Names (SANs) leaking internal-only hostnames** (e.g., `*.internal.corp`, staging/admin hosts) or unexpected origin domains.
2. **Legacy TLS Protocol & Weak Cipher Negotiation**:
   ```bash
   # Check if deprecated TLS 1.0 / 1.1 protocols are accepted on sensitive portals
   openssl s_client -connect <subdomain>:443 -tls1   2>/dev/null | grep -E "Protocol|Cipher"
   openssl s_client -connect <subdomain>:443 -tls1_1 2>/dev/null | grep -E "Protocol|Cipher"

   # Optional comprehensive audit if testssl.sh / sslyze is available
   testssl.sh --fast <subdomain> | grep -E "CRITICAL|HIGH|MEDIUM"
   ```
   * **Accuracy Rule**: A negotiated RC4/3DES cipher or TLS 1.0 handshake confirms *protocol/cipher support*, not remote decryption. Only report weak TLS as a finding when it exposes critical/sensitive hosts (e.g., expired certs on live apps, SSLv3/Heartbleed, or deprecated TLS 1.0/1.1 on authentication/payment flows per `resources/finding_Validation_example.md`).
3. **Insecure Cleartext HTTP Services**:
   ```bash
   curl -s -I --max-time 5 "http://<subdomain>/"
   ```
   * Verify whether sensitive authentication portals, login forms, or checkout/API endpoints are served directly over unencrypted `HTTP` (port 80) without redirecting to `HTTPS`.

---

### Step 3: DNS Zone Transfer (`AXFR`) & Authoritative DNS Checks
Test authoritative nameservers for misconfigured zone transfers that leak internal hostnames and IP maps:
```bash
# Retrieve authoritative nameservers
dig NS <target_domain> +short

# Test AXFR against each nameserver
for ns in $(dig NS <target_domain> +short); do
  echo "=== Testing AXFR on $ns ==="
  dig AXFR <target_domain> @"$ns" 2>/dev/null | grep -v "^;" | head -n 40
done
```
* **Email Authentication Posture (Intel / Context)**: Inspect `SPF`, `DMARC` (`_dmarc.<target_domain>`), and `CAA` records via `dig TXT` to document posture in `curren_security_posture.md`. Never send spoofed test emails to external inboxes unless explicitly authorized, and never report missing `CAA` standalone.

---

### Step 4: Mutual TLS (mTLS) Boundary & Edge-Header Bypass Testing
When an endpoint enforces or advertises client-certificate authentication (`mTLS`) at a reverse proxy (Nginx, HAProxy, Envoy):

1. **Test Unprotected Bypass Paths**:
   ```bash
   for path in /health /status /metrics /api/health /internal/api; do
     curl -sk -o /dev/null -w "$path -> %{http_code}\n" "https://<subdomain>$path"
   done
   ```
   * Only flag bypass paths if they expose sensitive data (metrics, topology, internal endpoints) rather than an empty `200 OK` health check.
2. **Test Edge mTLS Header Spoofing**:
   If a proxy terminates mTLS and passes client identity downstream via headers, test whether client-supplied headers are stripped:
   ```bash
   for combo in \
     "X-SSL-Client-Verify: SUCCESS|X-SSL-Client-S-DN: CN=admin" \
     "ssl-client-verify: SUCCESS|ssl-client-subject-dn: CN=admin" \
     "X-Client-Verify: SUCCESS|X-Client-DN: CN=admin" \
     "X-Forwarded-Client-Cert: By=spiffe://x;Hash=0;Subject=\"CN=admin\""; do
     h1="${combo%%|*}"; h2="${combo##*|}"
     code=$(curl -sk -o /dev/null -w "%{http_code}" "https://<subdomain>/internal/" -H "$h1" -H "$h2")
     echo "$h1 | $h2 -> $code"
   done
   ```
   * **Validation Gate**: Confirm an actual state transition (`401`/`403` without headers flipping to `200` with privileged internal content when headers are supplied). A `200` both with and without the header means the path lacked mTLS enforcement to begin with.

---

### Step 5: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings)**:
  * Standalone missing `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, or `CAA` records (hygiene observations with no demonstrated exploit).
  * Weak cipher support (e.g., 3DES/SWEET32) on low-sensitivity static assets without a realistic attack path.
  * `AXFR` returning `Transfer failed` / `REFUSED`, or SPF/DMARC informational observations without demonstrable domain abuse scope.
  * Self-signed certificates on intentionally offline or unreachable internal hosts not serving public traffic.
* **Report (Confirmed Exposures)**:
  * Live authentication portals, APIs, or payment flows served over cleartext HTTP without HTTPS enforcement, or using expired/untrusted TLS certificates or deprecated TLS 1.0/1.1.
  * TLS certificates or `AXFR` zone transfers disclosing internal hostnames, private RFC 1918 IPs, or hidden staging/admin infrastructure.
  * Confirmed mTLS boundary bypass (via unprotected subpaths or unstripped proxy trust headers) granting access to privileged internal functionality.

---

## End Goal

Deliver validated TLS, certificate, and network-layer findings that:
1. Identify the exact host, port, certificate/protocol flaw, or DNS/mTLS bypass mechanism.
2. Provide direct command output comparing baseline vs. exposed behavior.
3. Demonstrate real-world security impact while excluding generic browser/DNS hygiene noise.

