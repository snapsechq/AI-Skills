# Email Security & Mail-Server Exposure Skill

## Objective

Act as an **Email Security & Domain Spoofing Specialist**. Systematically audit all in-scope root domains, brand domains, and mail-enabled subdomains in `session-<session_id>/assets.json` to identify **missing or weak DMARC/SPF policies enabling domain spoofing, dangling SPF `include:`/MX targets, and exposed mail-server relays or webmail interfaces**.

---

## Methodology

### Step 1: Identify All Domains & Mail-Related Assets
Query `session-<session_id>/assets.json` for subdomains, DNS records, and open mail ports (`25`, `465`, `587`, `993`, `995`):
```bash
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains
python3 scripts/query_assets.py session-<session_id>/assets.json --open-ports
```
Extract every unique registered base domain (`domain`) and any mail-related subdomains (`mail.*`, `smtp.*`, `mx.*`, `webmail.*`, `autodiscover.*`).

### Step 2: Audit SPF, DMARC & DKIM DNS Policies
For each unique domain and active mail-sending subdomain, query `TXT` and `MX` records:
```bash
# Check MX records
dig +short <domain> MX

# Check SPF TXT record
dig +short <domain> TXT | grep -i "v=spf1"

# Check DMARC TXT record
dig +short _dmarc.<domain> TXT

# Check MTA-STS (optional hardening context)
dig +short _mta-sts.<domain> TXT
```

Evaluate each domain against spoofing risk:
| Check | Vulnerable Condition | Security Impact |
|---|---|---|
| **Missing DMARC** | No `_dmarc.<domain>` TXT record on an active/brand domain | Attackers can spoof `From:` headers to phish customers/employees |
| **Non-Enforcing DMARC** | `p=none` without enforcement (`quarantine`/`reject`) | Spoofed emails are still delivered to recipient inboxes |
| **Permissive SPF** | `+all` (allow any sender) or missing SPF alongside weak DMARC | Any external host passes SPF authorization |
| **Broken SPF (>10 Lookups)** | Exceeds RFC 7208 10-DNS-lookup limit (`permerror`) | Breaks legitimate SPF evaluation and weakens alignment |
| **Dangling SPF/MX Target** | `include:` or `MX` points to an unregistered/expired third-party domain | External attacker can register the target and send authorized mail |

### Step 3: Check Exposed Webmail & Mail-Server Listeners
For any asset exposing `25/tcp`, `465/tcp`, `587/tcp`, or webmail hostnames (`webmail.*`, `roundcube.*`, `owa.*`):
1. Probe webmail endpoints using `scripts/probe_asset.py` or `curl -sI` to check for unauthenticated admin panels, exposed installation/setup paths (`/installer/`, `/setup.php`), or outdated/vulnerable webmail software.
2. **Banner Check (Non-Destructive):** Inspect SMTP banner (`EHLO`) safely without sending spoofed emails or mass-relaying traffic. Never send unsolicited phishing or relay test messages to external recipients.

### Step 4: Non-Findings vs. Real Exposures
Follow `resources/finding_Validation_example.md` and `schema/output_rules.md`:

* **Reject (Non-Findings):**
  * Non-mail subdomains (e.g., `cdn.example.com`, `static.example.com`) that do not have `MX` records and are covered by a root domain DMARC policy (`p=reject` or `p=quarantine` without `sp=none`).
  * Parked/inactive domains that already publish `v=spf1 -all` and `v=DMARC1; p=reject;`.
  * Subjective complaints about `~all` (SoftFail) when `DMARC` is already strictly enforced with `p=reject`.
* **Report (Confirmed Exposures):**
  * Active corporate, brand, or mail-enabled (`MX` present) domains with **no DMARC record** or `p=none` combined with permissive/missing SPF.
  * SPF records containing `+all` or a **dangling/unclaimed `include:`** or `MX` domain.
  * Exposed webmail admin/installer interfaces or unauthenticated mail management portals.

---

## End Goal

Deliver validated, high-confidence findings for domains vulnerable to email spoofing, dangling mail/SPF infrastructure, and exposed mail-server management interfaces.
