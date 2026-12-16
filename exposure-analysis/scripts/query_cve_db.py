#!/usr/bin/env python3
"""
query_cve_db.py
Deterministic NIST NVD 2.0 + CISA KEV lookup helper for exposure-analysis.
Normalizes common software/service names to CPE 2.3 strings, queries NVD 2.0
(cpeName with keywordSearch fallback), optionally checks CISA KEV active
exploitation status, and computes recommended exposure severity from CVSS.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE_PATH = Path("/tmp/cisa_kev_cache.json")
KEV_CACHE_TTL_SEC = 86400

# Common (product_alias) -> (cpe_vendor, cpe_product, cpe_part)
VENDOR_PRODUCT_MAP = {
    "nginx": ("f5", "nginx", "a"),
    "apache": ("apache", "http_server", "a"),
    "httpd": ("apache", "http_server", "a"),
    "apache_http_server": ("apache", "http_server", "a"),
    "openssh": ("openbsd", "openssh", "a"),
    "openssl": ("openssl", "openssl", "a"),
    "redis": ("redis", "redis", "a"),
    "mongodb": ("mongodb", "mongodb", "a"),
    "elasticsearch": ("elastic", "elasticsearch", "a"),
    "kibana": ("elastic", "kibana", "a"),
    "grafana": ("grafana", "grafana", "a"),
    "jenkins": ("jenkins", "jenkins", "a"),
    "gitlab": ("gitlab", "gitlab", "a"),
    "wordpress": ("wordpress", "wordpress", "a"),
    "tomcat": ("apache", "tomcat", "a"),
    "php": ("php", "php", "a"),
    "mysql": ("oracle", "mysql", "a"),
    "postgresql": ("postgresql", "postgresql", "a"),
    "postgres": ("postgresql", "postgresql", "a"),
    "spring_boot": ("vmware", "spring_boot", "a"),
    "kubernetes": ("kubernetes", "kubernetes", "a"),
    "docker": ("docker", "docker", "a"),
    "harbor": ("goharbor", "harbor", "a"),
    "argocd": ("argoproj", "argo_cd", "a"),
    "fortios": ("fortinet", "fortios", "o"),
    "pan-os": ("paloaltonetworks", "pan-os", "o"),
    "netscaler": ("citrix", "netscaler_adc", "a"),
    "exim": ("exim", "exim", "a"),
    "postfix": ("postfix", "postfix", "a"),
    "proftpd": ("proftpd", "proftpd", "a"),
    "vsftpd": ("vsftpd_project", "vsftpd", "a"),
    "samba": ("samba", "samba", "a"),
    "iis": ("microsoft", "internet_information_services", "a"),
}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def build_cpe23(product, version, vendor=None, part="a"):
    prod_key = product.strip().lower().replace(" ", "_").replace("-", "_")
    if prod_key in VENDOR_PRODUCT_MAP and not vendor:
        v, p, pt = VENDOR_PRODUCT_MAP[prod_key]
        return f"cpe:2.3:{pt}:{v}:{p}:{version.strip()}:*:*:*:*:*:*:*"
    v = (vendor or product).strip().lower().replace(" ", "_")
    p = product.strip().lower().replace(" ", "_")
    return f"cpe:2.3:{part}:{v}:{p}:{version.strip()}:*:*:*:*:*:*:*"


def cvss_to_severity(score, kev_listed=False, exposure_context="standard", is_eol=False):
    # Exposed management software that is EOL or has any CVE is always a critical exposure
    if exposure_context == "management":
        if is_eol or score is not None or kev_listed:
            return "critical"
        return "high"

    base = "info"
    if score is None:
        base = "high" if kev_listed else "medium"
    elif score >= 9.0:
        base = "critical"
    elif score >= 7.0:
        base = "critical" if kev_listed else "high"
    elif score >= 4.0:
        base = "high" if kev_listed else "medium"
    elif score > 0.0:
        base = "low"

    if is_eol and SEVERITY_RANK.get(base, 0) < SEVERITY_RANK["high"]:
        base = "high"
    if exposure_context == "datastore" and SEVERITY_RANK.get(base, 0) < SEVERITY_RANK["high"]:
        base = "high"
    return base


def fetch_json(url, headers=None, retries=3, backoff=2.0):
    hdrs = {"User-Agent": "SnapSecExposureAnalyzer/1.0"}
    if headers:
        hdrs.update(headers)
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < retries - 1:
                time.sleep(backoff * (attempt + 1))
                continue
            raise
        except Exception:
            if attempt < retries - 1:
                time.sleep(backoff)
                continue
            raise


def load_kev_set():
    try:
        if KEV_CACHE_PATH.exists():
            age = time.time() - KEV_CACHE_PATH.stat().st_mtime
            if age < KEV_CACHE_TTL_SEC:
                data = json.loads(KEV_CACHE_PATH.read_text(encoding="utf-8"))
                return {v.get("cveID") for v in data.get("vulnerabilities", []) if v.get("cveID")}
        data = fetch_json(CISA_KEV_URL, retries=2)
        KEV_CACHE_PATH.write_text(json.dumps(data), encoding="utf-8")
        return {v.get("cveID") for v in data.get("vulnerabilities", []) if v.get("cveID")}
    except Exception:
        return set()


def extract_cvss(metrics):
    for key in ("cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if arr:
            cdata = arr[0].get("cvssData") or {}
            return cdata.get("baseScore"), str(cdata.get("baseSeverity") or "").lower(), key
    arr2 = metrics.get("cvssMetricV2") or []
    if arr2:
        cdata = arr2[0].get("cvssData") or {}
        return cdata.get("baseScore"), str(arr2[0].get("baseSeverity") or "").lower(), "cvssMetricV2"
    return None, "unknown", "none"


def parse_nvd_response(data, kev_set, exposure_context="standard", is_eol=False):
    parsed = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve") or {}
        cid = cve.get("id")
        if not cid:
            continue
        score, base_sev, metric_ver = extract_cvss(cve.get("metrics") or {})
        kev_listed = cid in kev_set
        rec_sev = cvss_to_severity(score, kev_listed=kev_listed, exposure_context=exposure_context, is_eol=is_eol)
        descs = cve.get("descriptions") or []
        desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
        parsed.append({
            "cve_id": cid,
            "published": cve.get("published"),
            "cvss_score": score,
            "cvss_base_severity": base_sev,
            "cvss_version": metric_ver,
            "cisa_kev": kev_listed,
            "recommended_severity": rec_sev,
            "description": desc[:300],
        })
    parsed.sort(key=lambda x: (SEVERITY_RANK.get(x["recommended_severity"], 0), x["cvss_score"] or 0.0), reverse=True)
    return parsed


def query_nvd(cpe=None, product=None, version=None, vendor=None, part="a", check_kev=False, max_results=20, exposure_context="standard", is_eol=False):
    headers = {}
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key

    kev_set = load_kev_set() if check_kev else set()
    target_cpe = cpe or (build_cpe23(product, version, vendor=vendor, part=part) if product and version else None)

    cves = []
    query_mode = "cpeName"
    if target_cpe:
        qs = urllib.parse.urlencode({"cpeName": target_cpe, "resultsPerPage": max_results})
        try:
            data = fetch_json(f"{NVD_API_URL}?{qs}", headers=headers)
            cves = parse_nvd_response(data, kev_set, exposure_context=exposure_context, is_eol=is_eol)
        except Exception as e:
            query_mode = f"cpeName_error({e})"

    # Fallback to keywordSearch if cpeName returned 0 results
    if not cves and product and version:
        query_mode = "keywordSearch_fallback"
        qs = urllib.parse.urlencode({"keywordSearch": f"{product} {version}", "resultsPerPage": max_results})
        data = fetch_json(f"{NVD_API_URL}?{qs}", headers=headers)
        cves = parse_nvd_response(data, kev_set, exposure_context=exposure_context, is_eol=is_eol)

    highest_sev = cvss_to_severity(None, kev_listed=False, exposure_context=exposure_context, is_eol=is_eol) if (is_eol or exposure_context != "standard") else "none"
    if cves:
        highest_sev = max(
            (c["recommended_severity"] for c in cves),
            key=lambda s: SEVERITY_RANK.get(s, 0),
        )

    return {
        "product": product,
        "version": version,
        "cpe": target_cpe,
        "exposure_context": exposure_context,
        "is_eol": is_eol,
        "query_mode": query_mode,
        "total_cves": len(cves),
        "highest_recommended_severity": highest_sev,
        "cves": cves,
    }


def main():
    parser = argparse.ArgumentParser(description="Query NIST NVD 2.0 + CISA KEV for fingerprinted software versions")
    parser.add_argument("--product", help="Software/service product name (e.g. nginx, apache, openssh)")
    parser.add_argument("--version", help="Exact software version (e.g. 2.4.49, 8.2p1)")
    parser.add_argument("--vendor", default=None, help="Optional CPE vendor override")
    parser.add_argument("--part", default="a", choices=["a", "o", "h"], help="CPE part (a=app, o=os, h=hardware)")
    parser.add_argument("--cpe", default=None, help="Explicit CPE 2.3 string")
    parser.add_argument("--check-kev", action="store_true", help="Cross-check CISA Known Exploited Vulnerabilities")
    parser.add_argument("--exposure-context", default="standard", choices=["management", "datastore", "standard"], help="Exposure asset context for severity scoring")
    parser.add_argument("--eol", action="store_true", help="Flag if the detected software/firmware version is End-of-Life (EOL)")
    parser.add_argument("--max-results", type=int, default=20, help="Max NVD results to return")
    args = parser.parse_args()

    if not args.cpe and not (args.product and args.version):
        print("[-] Error: Provide either --cpe or both --product and --version", file=sys.stderr)
        sys.exit(1)

    try:
        res = query_nvd(
            cpe=args.cpe,
            product=args.product,
            version=args.version,
            vendor=args.vendor,
            part=args.part,
            check_kev=args.check_kev,
            max_results=args.max_results,
            exposure_context=args.exposure_context,
            is_eol=args.eol,
        )
        print(json.dumps(res, indent=2))
    except Exception as e:
        print(json.dumps({"error": str(e), "product": args.product, "version": args.version}, indent=2), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
