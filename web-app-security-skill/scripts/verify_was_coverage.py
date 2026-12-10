#!/usr/bin/env python3
"""
verify_was_coverage.py
Hard coverage gate verifying that 100% of OWASP domain_checks and 100% of
discovered endpoint_checks in coverage_plan.json have reached a terminal
verified status with non-empty evidence.
"""

import argparse
import json
import sys
from pathlib import Path

TERMINAL_STATUSES = {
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

    domain_checks = plan.get("domain_checks", [])
    endpoint_checks = plan.get("endpoint_checks", [])
    target_url = str(plan.get("target_url") or "").strip()

    incomplete_domains = [
        d for d in domain_checks
        if d.get("status") not in TERMINAL_STATUSES
        or not str(d.get("evidence") or "").strip()
    ]
    incomplete_endpoints = [
        e for e in endpoint_checks
        if e.get("status") not in TERMINAL_STATUSES
        or not str(e.get("evidence") or "").strip()
    ]

    tot_d = len(domain_checks)
    done_d = tot_d - len(incomplete_domains)
    tot_e = len(endpoint_checks)
    done_e = tot_e - len(incomplete_endpoints)

    print(f"[*] OWASP Domain Coverage: {done_d}/{tot_d}")
    print(f"[*] Endpoint Coverage: {done_e}/{tot_e}")

    if target_url and tot_e == 0:
        print("[-] Error: endpoint_checks is empty despite target_url being set. Crawl endpoints first.", file=sys.stderr)
        sys.exit(1)

    if incomplete_domains or incomplete_endpoints:
        if incomplete_domains:
            print(f"[-] Incomplete OWASP domains ({len(incomplete_domains)}):", file=sys.stderr)
            for d in incomplete_domains:
                print(f"    - {d.get('domain')} ({d.get('skill_guide')}) [status={d.get('status')}]", file=sys.stderr)
        if incomplete_endpoints:
            print(f"[-] Incomplete endpoints ({len(incomplete_endpoints)}):", file=sys.stderr)
            for e in incomplete_endpoints[:20]:
                print(f"    - {e.get('method', 'GET')} {e.get('endpoint')} [status={e.get('status')}]", file=sys.stderr)
        sys.exit(1)

    print("[+] 100% WAS domain and endpoint coverage gate passed.")
    sys.exit(0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify 100% WAS coverage in coverage_plan.json")
    parser.add_argument("coverage_plan", help="Path to session-<runId>/coverage_plan.json")
    args = parser.parse_args()
    verify(args.coverage_plan)
