# VPN & Remote-Access Gateway Exposure Skill

## Objective

Act as a **Perimeter & Remote-Access Gateway Specialist**. Systematically discover, fingerprint, and non-destructively assess **internet-facing SSL VPN appliances and remote-access gateways** (Cisco ASA/AnyConnect, Fortinet FortiGate, Citrix NetScaler/ADC, Palo Alto GlobalProtect, Pulse Secure/Ivanti Connect Secure, SonicWall, and F5 BIG-IP) for **outdated vulnerable versions, unauthenticated configuration/SAML metadata leaks, and known pre-auth exposure paths**.

---

## Methodology

### Step 1: Identify Remote-Access & VPN Subdomains
Query `session-<session_id>/assets.json` for remote-access hostnames, ports, and detected technologies:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
```
Prioritize hostnames matching remote-access patterns (`vpn.*`, `remote.*`, `connect.*`, `webvpn.*`, `intranet.*`, `citrix.*`, `portal.*`, `access.*`) and non-standard HTTPS management ports (`443`, `4443`, `8443`, `10443`).

---

### Step 2: Non-Disruptive Vendor & Version Fingerprinting
Send lightweight `HEAD`/`GET` requests (`-t` / rate-limited; appliances log heavily to SIEMs) to identify the exact vendor, product, and build:

| Vendor / Gateway | Probe Path | Header / Cookie / Body Fingerprint |
|---|---|---|
| **Cisco ASA / AnyConnect** | `/+CSCOE+/logon.html`, `/CSCOSSLC/config-auth` | `Set-Cookie: webvpn=`, body contains `AnyConnect` / `CSCOE` |
| **Fortinet FortiGate** | `/remote/login`, `/remote/info` | `Set-Cookie: SVPNCOOKIE=`, body contains `FortiGate` / `SSL-VPN` |
| **Citrix NetScaler / ADC** | `/`, `/vpn/index.html` | `Set-Cookie: NSC_AAA=` / `NSC_USER=`, `Server: NetScaler`, `NS[0-9.]+` |
| **Palo Alto GlobalProtect** | `/global-protect/login.esp` | `Set-Cookie: PHPSESSID=`, body contains `GlobalProtect Portal` / `panui-[0-9.]+` |
| **Pulse / Ivanti Connect Secure** | `/dana-na/auth/url_default/welcome.cgi` | `Set-Cookie: DSAuthSession=` / `DSPREAUTH=` |
| **SonicWall SMA / NetExtender** | `/cgi-bin/welcome` | `Set-Cookie: swap=` / `swapauth=`, body contains `SonicWall` / `SMA` |
| **F5 BIG-IP APM** | `/my.policy` | `Set-Cookie: BIGipServer*`, `MRHSession=` |

* **Operational Caution**: Never run aggressive scanners or credential brute-forcing against VPN gateways (high risk of account lockouts or disrupting critical perimeter infrastructure).

---

### Step 3: SAML SP Metadata & AAA Backend Inspection
Most enterprise VPNs expose anonymous SAML Service Provider metadata endpoints that reveal identity provider topology and signature-validation posture:

```bash
# Cisco ASA SAML SP metadata
curl -sk --max-time 8 "https://<target>/+CSCOE+/saml/sp/metadata" | head -n 50

# Fortinet SAML SP metadata
curl -sk --max-time 8 "https://<target>/remote/saml/metadata" | head -n 50

# Citrix SAML login / OpenID discovery
curl -sk --max-time 8 "https://<target>/oauth/idp/.well-known/openid-configuration" | head -n 50
```
Inspect retrieved metadata for:
* Weak SAML SP enforcement flags (`AuthnRequestsSigned="false"`, `WantAssertionsSigned="false"`).
* Backend AAA / IdP integration details (Entra ID / Okta / ADFS entity IDs, internal hostnames, or certificate details).

---

### Step 4: Non-Destructive CVE & Configuration Exposure Verification
When a vendor and build are identified, correlate against high-severity pre-auth CVEs while adhering strictly to **non-destructive detection only**:

1. **Read-Only / Endpoint-Presence Checks (No RCE or DoS Payloads)**:
   * **Cisco ASA**: Check whether legacy translation/file-read paths respond unexpectedly vs. returning `404`/`403` (`CVE-2018-0296` `/+CSCOT+/translation-table?type=mst&textdomain=/%2bCSCOE%2b/portal_inc.lua`, `CVE-2020-3452` `/+CSCOE+/files/file_name.html?Filename=Microsoft.Manifest`).
   * **Citrix NetScaler**: Check `/menu/neo` or `CVE-2019-19781` traversal posture (`--path-as-is`), and correlate firmware strings against advisory build thresholds (`CVE-2023-3519`, `CVE-2023-4966`).
   * **Fortinet / Ivanti / Palo Alto**: Correlate build/version metadata and check whether known vulnerable management paths (e.g., FortiOS `/remote/fgt_lang`, Ivanti `/dana-na/...`) return hardened `404`/`403` responses vs. unexpected exposure.
   * **Strict Safety Rules**:
     * **NEVER** execute DoS CVEs (e.g., `CVE-2024-20481`).
     * **NEVER** execute pre-auth RCE / command-injection payloads (`CVE-2024-3400`, `CVE-2024-21762`, `CVE-2024-21887`, `CVE-2021-22893`) or upload webshells against live VPN appliances.
     * **NEVER** dump or exfiltrate active user session tokens or password files; stop immediately at minimal presence/version proof and redact any sensitive headers/tokens.
2. **Default Credential Check Restraint**: Do not attempt multi-user brute force or repeated default password guesses against production VPN portals due to AD/RADIUS lockout risk.

---

### Step 5: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings)**:
  * A properly hardened, patched SSL VPN portal presenting a standard login page with stripped version banners and MFA/SSO enforcement.
  * Speculative CVE claims based solely on generic vendor detection when the vendor backports patches without changing HTTP headers.
  * A `404 Not Found` or `403 Forbidden` on probed CVE paths.
* **Report (Confirmed Exposures)**:
  * Confirmed vulnerable, unpatched VPN appliance build or non-destructively verified pre-auth file/config disclosure endpoint.
  * Exposed SAML SP metadata disclosing internal topology alongside weakened signature validation (`WantAssertionsSigned="false"`).
  * Unprotected VPN management interfaces or legacy admin panels exposed directly to the public internet without IP allowlisting or Zero Trust controls.

---

## End Goal

Deliver validated perimeter gateway findings that:
1. Identify the exact appliance vendor, exposed endpoint, and observed build/version evidence.
2. Prove exposure or misconfiguration via non-destructive verification without risking appliance availability or account lockouts.
3. Document clear remediation (patch build, restrict management plane, enforce signed SAML assertions).

