#!/usr/bin/env python3
"""
build_coverage_plan.py
Builds a deterministic 100% attack-surface coverage plan from split assets.json
and existing_exposures.json so no asset or existing exposure is skipped.
"""

import argparse
import json
import sys
from pathlib import Path

WEB_PORTS = {"80", "443", "3000", "5601", "8000", "8006", "8080", "8088", "8443", "8888", "9000", "9090"}


def _required_skills_for_asset(asset):
    """Map an asset record to required skill guides by type, port, and protocol."""
    atype = asset.get("type", "")
    props = asset.get("properties") or {}
    skills = set()

    if atype == "subdomain":
        skills.update(["dns-analysis.md", "wayback_analysis.md", "email-security.md"])
        status = props.get("subdomain_status", "live")
        if status != "dead":
            skills.update([
                "exposed-panels.md",
                "auth-sso-exposure.md",
                "saas-bi-exposure.md",
                "leaked-files.md",
                "api-exposures.md",
                "shadow-api-discovery.md",
                "js-analysis.md",
                "existing-control-coverage.md",
                "zero-trust-analysis.md",
                "tls-network-security.md",
                "cloud-misconfig.md",
                "cicd-registry-exposure.md",
                "vpn-gateway-exposure.md",
                "technology-specific-recon.md",
                "cve-version-matching.md",
            ])
    elif atype == "ip":
        skills.update([
            "port-analysis.md",
            "zero-trust-analysis.md",
            "existing-control-coverage.md",
            "tls-network-security.md",
        ])
    elif atype == "port":
        port_str = str(asset.get("value", "")).strip()
        service = str(props.get("port_service", "")).lower()
        skills.update(["port-analysis.md", "cve-version-matching.md"])
        if port_str in WEB_PORTS or "http" in service:
            skills.update([
                "exposed-panels.md",
                "auth-sso-exposure.md",
                "saas-bi-exposure.md",
                "leaked-files.md",
                "api-exposures.md",
                "shadow-api-discovery.md",
                "cicd-registry-exposure.md",
                "vpn-gateway-exposure.md",
                "existing-control-coverage.md",
                "technology-specific-recon.md",
                "cve-version-matching.md",
            ])
        if port_str in {"443", "8443", "636", "993", "995"} or "ssl" in service or "tls" in service:
            skills.add("tls-network-security.md")
        if port_str in {"2375", "2376", "2379", "6443", "10250"}:
            skills.add("k8s-container-exposure.md")
    elif atype == "web_server":
        skills.update([
            "exposed-panels.md",
            "auth-sso-exposure.md",
            "saas-bi-exposure.md",
            "leaked-files.md",
            "api-exposures.md",
            "shadow-api-discovery.md",
            "js-analysis.md",
            "existing-control-coverage.md",
            "zero-trust-analysis.md",
            "tls-network-security.md",
            "cloud-misconfig.md",
            "cicd-registry-exposure.md",
            "vpn-gateway-exposure.md",
            "technology-specific-recon.md",
            "cve-version-matching.md",
        ])
    elif atype == "api":
        skills.update([
            "api-exposures.md",
            "shadow-api-discovery.md",
            "auth-sso-exposure.md",
            "leaked-files.md",
            "existing-control-coverage.md",
            "zero-trust-analysis.md",
            "cloud-misconfig.md",
            "cve-version-matching.md",
        ])
    elif atype == "technology":
        skills.update(["technology-specific-recon.md", "cve-version-matching.md"])
    elif atype == "dns":
        skills.update(["dns-analysis.md", "email-security.md", "cloud-misconfig.md"])
    elif atype == "certificate":
        skills.add("tls-network-security.md")

    return sorted(skills)


def build_plan(session_dir):
    sdir = Path(session_dir)
    assets_file = sdir / "assets.json"
    exposures_file = sdir / "existing_exposures.json"

    if not assets_file.exists():
        print(f"[-] Error: {assets_file} not found", file=sys.stderr)
        sys.exit(1)

    with open(assets_file, "r", encoding="utf-8") as f:
        assets = json.load(f)

    existing_exposures = []
    if exposures_file.exists():
        with open(exposures_file, "r", encoding="utf-8") as f:
            existing_exposures = json.load(f)

    asset_entries = []
    total_skill_checks = 0
    for idx, asset in enumerate(assets):
        req_skills = _required_skills_for_asset(asset)
        total_skill_checks += len(req_skills)
        asset_entries.append({
            "id": f"asset-{idx}",
            "type": asset.get("type", "unknown"),
            "value": asset.get("value"),
            "subdomain": asset.get("subdomain"),
            "ip": asset.get("ip"),
            "required_skills": req_skills,
            "skill_checks": {
                skill: {
                    "status": "pending",
                    "findings_count": 0,
                    "evidence": "",
                }
                for skill in req_skills
            },
            "status": "pending",
            "notes": "",
        })

    exposure_entries = []
    for idx, exp in enumerate(existing_exposures):
        assoc = exp.get("associatedAsset") or {}
        exposure_entries.append({
            "id": exp.get("_id") or f"exposure-{idx}",
            "title": exp.get("title"),
            "current_severity": exp.get("severity"),
            "associatedAsset": assoc,
            "web_ui_checked": False,
            "schema_enrichment_checked": False,
            "status": "pending",
            "notes": "",
        })

    plan = {
        "total_assets": len(asset_entries),
        "total_skill_checks": total_skill_checks,
        "total_existing_exposures": len(exposure_entries),
        "assets": asset_entries,
        "existing_exposures": exposure_entries,
    }

    plan_json = sdir / "coverage_plan.json"
    with open(plan_json, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)

    print(f"[+] Coverage plan created: {plan_json}")
    print(f"    - Total assets tracked: {len(asset_entries)}")
    print(f"    - Total per-asset skill checks tracked: {total_skill_checks}")
    print(f"    - Total existing exposures tracked: {len(exposure_entries)}")
    return plan


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build 100% attack surface coverage plan from session assets")
    parser.add_argument("session_dir", help="Path to session-<session_id>/ directory")
    args = parser.parse_args()
    build_plan(args.session_dir)
