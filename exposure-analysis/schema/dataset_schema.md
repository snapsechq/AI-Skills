# Attack Surface Dataset Schema & Querying Guide

The ASM attack surface dump file provided in the execution context contains all discovered assets and existing findings.

---

## 1. Top-Level Structure

The input file (`assets-<orgId>-<runId>.json`) contains two primary arrays:

```json
{
  "assets": [
    /* Array of all discovered attack surface asset objects */
  ],
  "existing_exposures": [
    /* Array of previously identified exposures (DO NOT DUPLICATE) */
  ]
}
```

---

## 2. Splitting the Dataset

Before testing, split the dump file into separate files inside your session directory:

```bash
python3 scripts/split_dataset.py <path_to_dump_file> --out-dir session-<session_id>/
```

This generates:
* `session-<session_id>/assets.json`: Clean array of asset records.
* `session-<session_id>/existing_exposures.json`: Array of known exposures.
* Summary statistics (subdomain count, IP count, breakdown by type).

---

## 3. Asset Object Schema

Each asset in `assets` belongs to a specific `type`:

| Type | `value` Example | Description | Key `properties` Fields |
|---|---|---|---|
| `subdomain` | `api.example.com` | DNS hostname / subdomain | `subdomain_status` (`live`\|`dead`), `subdomain_status_code`, `subdomain_title`, `subdomain_full_url`, `subdomain_headers` |
| `ip` | `192.0.2.1` | Network IP address | `ip_country`, `ip_city`, `ip_org`, `ip_location` |
| `port` | `443` | Open port on host/IP | `port_service` (e.g. `http`, `ssh`, `redis`), `port_service_version`, `port_status` (`open`), `port_protocol` (`tcp`) |
| `technology` | `WordPress` | Identified stack / library | `technology_description`, `technology_cpe`, `technology_website`, `technology_categories` |
| `web_server` | `https://api.example.com` | Web server instance | Associated subdomain, headers, WAF data |
| `certificate` | `*.example.com` | SSL/TLS Certificate | `certificate_common_name`, `certificate_valid_to`, `certificate_is_expired`, `certificate_tls_version` |
| `dns` | `example.com` | DNS Record | `dns_class`, `dns_ttl` |
| `api` | `/v1/users` | Discovered API endpoint | `api_status_code`, `api_headers`, `api_technique` |

### Core Correlation Attributes:
Assets are linked by common fields:
* `domain`: Base registered domain (e.g. `example.com`).
* `subdomain`: Hostname that the asset belongs to (e.g. a port or technology record will have `subdomain: "admin.example.com"`).
* `ip`: IP address associated with the asset (e.g. `ip: "192.0.2.1"`).
* `externally_reachable`: Boolean indicating public accessibility.

---

## 4. Existing Exposures Schema

Each item in `existing_exposures` represents a previously reported exposure:
```json
{
  "_id": "670...",
  "associatedAsset": {
    "type": "subdomain",
    "value": "portal.example.com",
    "subdomain": "portal.example.com"
  },
  "title": "Exposed Git Repository Metadata",
  "severity": "high",
  "state": "In Review"
}
```

> **CRITICAL RULE**: Any finding already listed in `existing_exposures` is an already known issue. Do NOT report it again in your final output, as doing so creates duplicate vulnerabilities.

---

## 5. Querying Assets with `scripts/query_assets.py`

Use the dedicated querying interface to inspect and correlate assets:

```bash
# 1. Summary of all asset types and exposures
python3 scripts/query_assets.py <assets_file> --summary

# 2. List all unique subdomains with their status, resolved IPs, and open ports
python3 scripts/query_assets.py <assets_file> --list-subdomains

# 3. List all unique IPs with geolocation and open ports
python3 scripts/query_assets.py <assets_file> --list-ips

# 4. Get complete correlated profile for an asset (ports, services, tech)
python3 scripts/query_assets.py <assets_file> --get-asset admin.example.com

# 5. List all open ports with service banners and versions
python3 scripts/query_assets.py <assets_file> --open-ports

# 6. List all identified technologies and which assets use them
python3 scripts/query_assets.py <assets_file> --technologies

# 7. List existing exposures to avoid reporting duplicates
python3 scripts/query_assets.py <dump_or_exposures_file> --exposures

# Append --json to any command to receive raw JSON for scripting/piping
python3 scripts/query_assets.py session-<session_id>/assets.json --list-subdomains --json
```
