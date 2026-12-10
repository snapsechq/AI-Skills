#!/usr/bin/env python3
"""
verify_cloud_coverage.py
Hard coverage gate verifying that 100% of ingested scanner findings (Phase A),
all 7 proactive security domains (Phase B), and the active provider playbook
have reached a terminal verified status with non-empty evidence.
"""

import argparse
import json
import sys
from pathlib import Path

TERMINAL_SCANNER_STATUSES = {"confirmed", "mitigated", "false_positive"}
TERMINAL_PROACTIVE_STATUSES = {
    "completed_findings_found",
    "completed_no_exposure",
    "not_applicable_verified",
}


def verify(plan_path):
    p = Path(plan_path)
    if not p.exists():
        print(f"[-] Error: Coverage plan not found: {plan_path}", file=sys.stderr)
        sys.exit(1)

    with open(p, "r", encoding="utf-8") as f:
        plan = json.load(f)

    scanner_checks = plan.get("scanner_findings_checks", [])
    domain_checks = plan.get("domain_checks", [])
    provider_checks = plan.get("provider_checks", [])

    incomplete_scanner = [
        s for s in scanner_checks
        if s.get("status") not in TERMINAL_SCANNER_STATUSES
        or not str(s.get("evidence") or "").strip()
    ]
    incomplete_domains = [
        d for d in domain_checks
        if d.get("status") not in TERMINAL_PROACTIVE_STATUSES
        or not str(d.get("evidence") or "").strip()
    ]
    incomplete_providers = [
        pr for pr in provider_checks
        if pr.get("status") not in TERMINAL_PROACTIVE_STATUSES
        or not str(pr.get("evidence") or "").strip()
    ]

    tot_s = len(scanner_checks)
    done_s = tot_s - len(incomplete_scanner)
    tot_d = len(domain_checks)
    done_d = tot_d - len(incomplete_domains)
    tot_p = len(provider_checks)
    done_p = tot_p - len(incomplete_providers)

    print(f"[*] Phase A (Scanner Findings): {done_s}/{tot_s}")
    print(f"[*] Phase B (7 Security Domains): {done_d}/{tot_d}")
    print(f"[*] Phase B (Provider Playbook): {done_p}/{tot_p}")

    if incomplete_scanner or incomplete_domains or incomplete_providers:
        if incomplete_scanner:
            print(f"[-] Incomplete scanner findings ({len(incomplete_scanner)}):", file=sys.stderr)
            for s in incomplete_scanner[:15]:
                print(f"    - {s.get('id')} [{s.get('check_id')}] ({s.get('resource_id')}) [status={s.get('status')}]", file=sys.stderr)
        if incomplete_domains:
            print(f"[-] Incomplete proactive domains ({len(incomplete_domains)}):", file=sys.stderr)
            for d in incomplete_domains:
                print(f"    - {d.get('domain')} ({d.get('skill_guide')}) [status={d.get('status')}]", file=sys.stderr)
        if incomplete_providers:
            print(f"[-] Incomplete provider playbooks ({len(incomplete_providers)}):", file=sys.stderr)
            for pr in incomplete_providers:
                print(f"    - {pr.get('playbook')} ({pr.get('check_scope')}) [status={pr.get('status')}]", file=sys.stderr)
        sys.exit(1)

    print("[+] 100% Phase A + Phase B cloud coverage gate passed.")
    sys.exit(0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify 100% Phase A & Phase B coverage in coverage_plan.json")
    parser.add_argument("coverage_plan", help="Path to session-<runId>/coverage_plan.json")
    args = parser.parse_args()
    verify(args.coverage_plan)
