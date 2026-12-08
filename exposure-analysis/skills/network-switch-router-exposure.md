# Network Switch & Router Exposure Skill

## Objective

Act as a **Network Infrastructure & Perimeter Device Specialist**. Systematically discover, fingerprint, and non-destructively assess **internet-facing network switches, routers, and out-of-band management planes** (Cisco IOS / IOS-XE / NX-OS, Juniper Junos, Arista EOS, MikroTik RouterOS, Ubiquiti EdgeOS / UniFi, HPE / Aruba, Huawei VRP) for **exposed management interfaces, insecure legacy protocols, weak SNMP/authentication controls, configuration leaks, and outdated vulnerable firmware**.

---

## Methodology

### Step 1: Identify Network Device & Management Assets
Query `session-<session_id>/assets.json` for hostnames, IPs, open ports, and technologies associated with routing, switching, or network management:
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
```
Prioritize:
* **Hostname patterns:** `gw.*`, `rtr.*`, `router.*`, `sw.*`, `switch.*`, `core.*`, `edge.*`, `border.*`, `bgp.*`, `mgmt.*`, `oob.*`, `noc.*`, `console.*`, `isp.*`, `wan.*`.
* **Management & Network Ports:**
  * **Core Management:** `22` (SSH), `23` (Telnet), `80`/`443`/`8080`/`8443` (Web UI / RESTCONF), `161`/`162` UDP (SNMP), `830` (NETCONF), `69` UDP (TFTP).
  * **Vendor-Specific & Provisioning:** `4786` (Cisco Smart Install), `8291` (MikroTik Winbox), `8728`/`8729` (MikroTik API), `7547` (CWMP / TR-069).
  * **Routing, Overlay & Legacy:** `179` (BGP), `123` UDP (NTP), `1900` UDP / `5000` TCP (UPnP), `5351` UDP (NAT-PMP), `4789` UDP (VXLAN), `6633`/`6653` (OpenFlow), `1723` (PPTP).

---

### Step 2: Non-Disruptive Vendor & OS Fingerprinting
Use lightweight, rate-limited probes to identify the device vendor, OS, and firmware version:

| Vendor / Platform | Probe / Port | Fingerprint Indicators |
|---|---|---|
| **Cisco IOS / IOS-XE / NX-OS** | `443`/`80` (`/webui/`, `/level/15/exec/-/`), `22` SSH, `4786` | `Server: cisco-IOS`, `IOS-XE`, `webui` redirect, SSH banner `Cisco-*` |
| **Juniper Junos** | `443`/`80` (`/`, `/php/login.php`), `22` SSH, `830` | `J-Web` title, `Juniper`, `JUNOS` in SSH/HTTP headers |
| **MikroTik RouterOS** | `80`/`443` (`/webfig/`), `8291`, `8728`/`8729` | `RouterOS` / `WebFig` title, Winbox listener `8291` |
| **Ubiquiti EdgeOS / UniFi** | `443`/`8443` (`/`, `/api/self`) | `EdgeOS`, `UniFi Network`, `ubnt` headers/certificates |
| **Arista EOS** | `443`/`80` (`/command-api`), `22` SSH | `eAPI` / `Arista` in HTTP/SSH banners |
| **HPE / Aruba / Huawei** | `80`/`443`, `22` SSH, `161` UDP | `ProCurve`, `ArubaOS`, `Huawei VRP` in banners or TLS certs |
| **Zyxel / D-Link / TP-Link / Netgear** | `80`/`443`/`8080`, `23` Telnet | `ZyWALL`, `Omada`, `ProSAFE`, `D-Link` in HTTP title/headers |
| **CWMP / TR-069 (CPE Routers)** | `7547` TCP | `TR-069` / `CWMP` / `RomPager` HTTP headers |

* **Operational Caution:** Never run aggressive port scans, packet floods, or credential brute-forcing against core/edge routers and switches. Disrupting management planes can impact organizational connectivity.

---

### Step 3: Management Plane & Protocol Exposure Checks
1. **Unencrypted Management Protocols:**
   * Check if **Telnet (TCP/23)** or **HTTP Web UI (TCP/80)** is exposed directly to the public internet without VPN/Zero Trust/IP allowlisting.
   * Confirm whether HTTP management redirects to HTTPS or serves a plaintext login form.
2. **SNMP Exposure (UDP/161):**
   * Perform a **read-only** `snmpget` check for `sysDescr.0` (`1.3.6.1.2.1.1.1.0`) using only standard default community strings (`public`, `private`):
     ```bash
     snmpget -v2c -c public -t 3 -r 1 <target_ip> 1.3.6.1.2.1.1.1.0
     ```
   * **Strict Rule:** Never use `snmpset` or attempt to modify device state, and never brute-force community strings.
3. **Exposed Control, Provisioning & Legacy Protocols:**
   * **Cisco Smart Install (TCP/4786):** Verify if port `4786` is reachable externally (exposes unauthenticated config/image manipulation).
   * **NETCONF (TCP/830) / RESTCONF / eAPI:** Check if API-driven management endpoints are publicly reachable without IP restrictions.
   * **MikroTik Winbox (TCP/8291) / API (TCP/8728):** Verify external reachability of management listeners.
   * **TFTP (UDP/69):** Check if TFTP is exposed externally on routers/switches, which often serves unauthenticated `running-config`, `startup-config`, or `router.cfg` files.
   * **UPnP (UDP/1900) / NAT-PMP (UDP/5351):** Verify if WAN-facing UPnP/NAT-PMP is enabled, allowing external attackers to map internal ports or enumerate LAN topology.
   * **CWMP / TR-069 (TCP/7547):** Check for exposed ISP/CPE remote management listeners.
   * **NTP (UDP/123) & Routing Plane (TCP/179 BGP, TCP/6633 OpenFlow, UDP/4789 VXLAN):** Check for NTP mode 6/7 (`ntpq -c rv`) leaking OS/version/peers, or unfiltered BGP/OpenFlow/VXLAN listeners exposed to the internet.

---

### Step 4: Authentication & Configuration Exposure Checks
1. **Unauthenticated & Default-Credential Web UIs (Non-Destructive):**
   * Probe detected Web UIs (`/`, `/webui/`, `/webfig/`, `/login`, `/admin`) to check if administrative dashboards load without authentication.
   * If a login page is present, test **only** empty/blank credentials or well-known vendor factory defaults (e.g., `admin`/`admin`, `admin`/<blank>, `ubnt`/`ubnt`)—stop immediately on first confirmation.
2. **Configuration & Backup Leaks:**
   * Check for exposed configuration files or diagnostic endpoints on HTTP/HTTPS (e.g., `/running-config`, `/startup-config`, `/config.bin`, `/backup.cfg`, `/cgi-bin/`).
   * **Strict Rule:** If a configuration file or authenticated admin UI is reached, capture minimal proof (e.g., device hostname/OS banner), redact any SNMP strings, PSKs, or password hashes, and stop immediately.

---

### Step 5: Non-Destructive Firmware & CVE Correlation
When an exact OS and firmware version is confirmed from banners, TLS certificates, or SNMP `sysDescr`, cross-reference against high-severity internet-exposed router/switch CVEs:

* **Cisco IOS / IOS-XE / Small Business:**
  * `CVE-2023-20198` & `CVE-2023-20273` (IOS-XE Web UI auth bypass / privilege 15): Check if `/webui/` is exposed and correlate IOS-XE version.
  * `CVE-2018-0171` (Cisco Smart Install TCP/4786): Report exposed `4786` listener without sending exploitation payloads.
  * `CVE-2019-1653` (Cisco RV320/RV325): Check if `/cgi-bin/config.exp` is accessible without auth (stop immediately if confirmed).
* **Juniper Junos (J-Web):**
  * `CVE-2023-36844`, `CVE-2023-36845`, `CVE-2023-36846`, `CVE-2023-36847` (J-Web pre-auth file upload / PHP env manipulation) & `CVE-2024-21591`: Correlate Junos version and verify whether J-Web (`/php/login.php`) is exposed externally.
* **MikroTik RouterOS:**
  * `CVE-2018-14847` (Winbox directory traversal / credential leak) & `CVE-2023-32154`: Correlate RouterOS version from Winbox/WebFig/SNMP banners.
* **Ubiquiti / Zyxel / D-Link / Netgear:**
  * Zyxel `CVE-2023-28771` / `CVE-2022-30525` (exposed ZyWALL/USG web UI), UniFi `CVE-2021-44228` (Log4j on outdated UniFi Network), and legacy `/cgi-bin/` config disclosure flaws.
* **Strict Safety Rules:**
  * **NEVER** execute RCE, memory corruption, or DoS payloads against live network infrastructure.
  * Only report a CVE when the exact vulnerable version/build is confirmed or a safe, read-only endpoint-presence check proves exposure.

---

### Step 6: Non-Findings vs. Real Exposures
Follow the strict validation constraints in `resources/finding_Validation_example.md`:

* **Reject (Non-Findings):**
  * HTTPS management portals protected by IP allowlisting, Zero Trust, or MFA/SSO returning `403 Forbidden` or timeout.
  * Speculative CVE claims based solely on vendor name without confirmed firmware version.
* **Report (Confirmed Exposures):**
  * Internet-exposed switch/router Web UI, Telnet (`23`), Winbox (`8291`), or Smart Install (`4786`) reachable without VPN/Zero Trust/IP restrictions.
  * SNMPv1/v2c (`UDP/161`) responding to default community strings (`public`/`private`) and leaking device/network telemetry.
  * Unauthenticated or default-credential access to a network device management interface, or exposed device configuration backups.
  * Confirmed vulnerable, unpatched router/switch firmware version exposed on a public management interface.

---

## End Goal

Deliver validated network infrastructure findings that:
1. Identify the exact device vendor, OS/firmware version (where observed), and exposed management port/protocol.
2. Prove exposure non-destructively without risking network availability or account lockouts.
3. Document clear remediation (restrict management planes to out-of-band VPN/IP allowlists, disable Telnet/SNMPv1-v2c/Smart Install, rotate credentials, and patch firmware).

