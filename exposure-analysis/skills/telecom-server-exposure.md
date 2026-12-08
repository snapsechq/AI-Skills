# Telecom Server & VoIP Exposure Skill

## Objective

Act as a **Telecom & VoIP Infrastructure Specialist**. Systematically discover, fingerprint, and non-destructively assess **internet-facing telecom servers, VoIP/SIP PBXs, Session Border Controllers (SBCs), signaling gateways, SMSC/SMPP relays, and OSS/BSS portals** for **exposed core signaling protocols, open SIP/TURN relays, unauthenticated provisioning/AMI interfaces, default-credential admin panels, and outdated vulnerable software**.

---

## Methodology

### Step 1: Identify Telecom & VoIP Assets
Query `session-<session_id>/assets.json` for hostnames, IPs, open ports, and technologies associated with telephony, messaging, or carrier infrastructure:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
```
Prioritize:
* **Hostname patterns:** `sip.*`, `voip.*`, `pbx.*`, `sbc.*`, `voice.*`, `trunk.*`, `ims.*`, `smpp.*`, `smsc.*`, `turn.*`, `stun.*`, `asterisk.*`, `freepbx.*`, `3cx.*`, `oss.*`, `bss.*`, `diameter.*`.
* **Telecom & Signaling Ports:**
  * **VoIP / SIP / Media:** `5060` (SIP UDP/TCP), `5061` (SIPS TLS), `5080` (SIP alt), `5038` (Asterisk AMI), `8088`/`8089` (Asterisk ARI/HTTP), `3478`/`5349` (STUN/TURN).
  * **Messaging & Core Signaling:** `2775` (SMPP), `3868`/`3869` (Diameter), `2123`/`2152`/`3386` (GTP-C / GTP-U), `2904`/`2905`/`2906` (SIGTRAN M2UA/M3UA/SUA), `1812`/`1813` (RADIUS).
  * **Management & Provisioning:** `80`/`443`/`8080`/`8443` (PBX/SBC/OSS Web UIs), `69` UDP (TFTP phone provisioning).

---

### Step 2: Non-Disruptive Telecom Fingerprinting
Send lightweight, single-packet `OPTIONS` or HTTP `HEAD`/`GET` probes to identify the platform and version:

| Platform / Service | Probe / Port | Fingerprint Indicators |
|---|---|---|
| **Asterisk / FreePBX** | `5060` SIP `OPTIONS`, `80`/`443` (`/admin/`), `5038` | `User-Agent: Asterisk PBX <ver>`, `FreePBX` title, `Asterisk Call Manager` banner |
| **FreeSWITCH / FusionPBX** | `5060` SIP `OPTIONS`, `443` | `User-Agent: FreeSWITCH-mod_sofia/<ver>`, `FusionPBX` |
| **Kamailio / OpenSIPS** | `5060` SIP `OPTIONS` | `Server: kamailio (<ver>)` or `OpenSIPS (<ver>)` |
| **3CX Phone System** | `443`/`5001`, `5060` | `3CX` Web Client / Management Console, `User-Agent: 3CXPhoneSystem` |
| **Cisco CUCM / Expressway** | `443`/`8443` (`/ccmadmin/`), `5060` | `Cisco-CUCM`, `Tandberg` / `Expressway` headers |
| **Ribbon / Oracle / AudioCodes SBC** | `443`, `5060`/`5061` | `Sonus`, `Acme Packet`, `AudioCodes` in SIP/HTTP banners |

* **Operational Caution:** Never run high-rate SIP scanners (`svwar`/`svcrack` floods) or call-generation tools against production PBXs or SBCs.

---

### Step 3: Telecom Protocol & Core Exposure Checks
1. **Core Signaling & Carrier Protocols Exposed to Internet (Critical):**
   * Verify whether **Diameter (`3868`)**, **GTP (`2123`/`2152`)**, **SIGTRAN (`2904`–`2906`)**, or **SMPP (`2775`)** are reachable from the public internet without IPsec, VPN, or carrier-peering ACLs.
   * Public reachability of core telecom signaling planes is a severe architectural exposure even without further interaction.
2. **SIP (`5060`/`5061`) & Open Relay / Toll Fraud Risk:**
   * Send a single `SIP OPTIONS` probe to check if the server responds without IP allowlisting, discloses exact software version, or permits unauthenticated `REGISTER`/`INVITE` without challenge (`401`/`407`).
   * Note whether plaintext SIP (`5060` UDP/TCP) is used instead of SIPS (`5061` TLS) for remote trunks/extensions.
3. **STUN/TURN (`3478`/`5349`) Open Relay:**
   * Check if a TURN server accepts unauthenticated allocations, which can be abused for traffic relaying or internal network pivoting.
4. **Asterisk AMI (`5038`) / ARI (`8088`):**
   * Check if the Asterisk Manager Interface (`5038`) or REST Interface (`8088`) is exposed externally.

---

### Step 4: PBX Web UI & Phone Provisioning Leaks
1. **Unauthenticated & Default-Credential Admin Portals:**
   * Probe PBX/SBC management paths (`/admin/`, `/ccmadmin/`, `/ucmuser/`, `/login`, `/provisioning/`).
   * If a login page is present, test **only** empty/blank credentials or well-known vendor defaults (stopping immediately on first confirmation).
2. **Phone Auto-Provisioning Config Leaks:**
   * Check for exposed provisioning directories (`/provisioning/`, `/cfg/`, `/tftp/`, `/yealink/`, `/polycom/`) serving `.xml` or `.cfg` files that contain SIP usernames, passwords, or internal server addresses (redact any credentials in output).

---

### Step 5: Non-Destructive Telecom CVE Correlation
When an exact version is confirmed from SIP `User-Agent`/`Server` headers or HTTP banners, correlate against high-severity telecom CVEs:
* **3CX:** Outdated 3CX Phone System builds (`CVE-2023-29059` supply-chain / vulnerable management console).
* **FreePBX / Asterisk:** Exposed `/admin/config.php` or outdated FreePBX/Asterisk versions with known pre-auth RCE/auth-bypass CVEs.
* **Cisco CUCM / Expressway:** Version correlation for `CVE-2023-20105`, `CVE-2024-20253`.
* **Kamailio / OpenSIPS / SBCs:** Version correlation against known SIP parser or memory-corruption CVEs.
* **Strict Safety Rules:**
  * **NEVER** place unauthorized calls, send SMS via SMPP, or inject Diameter/GTP/SIGTRAN signaling packets.
  * **NEVER** execute RCE or DoS payloads against live telecom infrastructure.

---

### Step 6: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings):**
  * A hardened SBC or SIP trunking endpoint on `5061` (TLS) that enforces mutual TLS or strict IP allowlisting and strips version headers.
  * Standard `401 Unauthorized` / `407 Proxy Authentication Required` responses on SIP `REGISTER` when no weak credentials or open relay exist.
* **Report (Confirmed Exposures):**
  * Core telecom signaling (`Diameter`, `GTP`, `SIGTRAN`, `SMPP`) or internal `Asterisk AMI` (`5038`) exposed directly to the public internet.
  * Unauthenticated or default-credential PBX/SBC/OSS admin portals, or exposed phone provisioning configs leaking SIP credentials.
  * Open TURN relay (`3478`/`5349`) or unauthenticated SIP relay permitting toll fraud.
  * Confirmed vulnerable, unpatched telecom server version exposed externally.

---

## End Goal

Deliver validated telecom infrastructure findings that:
1. Identify the exact telecom platform, exposed signaling/management port, and observed version evidence.
2. Prove exposure non-destructively without disrupting voice/messaging traffic or incurring toll fraud.
3. Document clear remediation (restrict signaling/AMI/provisioning to VPN/carrier ACLs, enforce SIPS/SRTP and mTLS, rotate SIP credentials, and patch vulnerable builds).

