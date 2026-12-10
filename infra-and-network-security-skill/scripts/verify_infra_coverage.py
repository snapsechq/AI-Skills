#!/usr/bin/env python3
"""
verify_infra_coverage.py
Hard coverage gate verifying that 100% of targets, 100% of discovered port_checks,
100% of offensive_sweep_checks, and internal_host_checks (if white-box SSH enabled)
have reached a terminal verified status with non-empty evidence.
"""

import argparse
import json
import sys
from pathlib import Path

TERMINAL_TARGET_STATUSES = {"live_verified", "unreachable_verified"}
TERMINAL_CHECK_STATUSES = {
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

    targets = plan.get("targets", [])
    port_checks = plan.get("port_checks", [])
    sweeps = plan.get("offensive_sweep_checks", [])
    internal = plan.get("internal_host_checks", [])

    inc_targets = [
        t for t in targets
        if t.get("status") not in TERMINAL_TARGET_STATUSES
        or not str(t.get("evidence") or "").strip()
    ]
    inc_ports = [
        pc for pc in port_checks
        if pc.get("status") not in TERMINAL_CHECK_STATUSES
        or not str(pc.get("evidence") or "").strip()
    ]
    inc_sweeps = [
        s for s in sweeps
        if s.get("status") not in TERMINAL_CHECK_STATUSES
        or not str(s.get("evidence") or "").strip()
    ]
    inc_internal = [
        ih for ih in internal
        if ih.get("status") not in TERMINAL_CHECK_STATUSES
        or not str(ih.get("evidence") or "").strip()
    ]

    print(f"[*] Targets Resolved: {len(targets) - len(inc_targets)}/{len(targets)}")
    print(f"[*] Per-Port Checks: {len(port_checks) - len(inc_ports)}/{len(port_checks)}")
    print(f"[*] Offensive Sweep Modules: {len(sweeps) - len(inc_sweeps)}/{len(sweeps)}")
    if internal:
        print(f"[*] White-Box Internal Host Checks: {len(internal) - len(inc_internal)}/{len(internal)}")

    if inc_targets or inc_ports or inc_sweeps or inc_internal:
        for label, items in [
            ("Incomplete targets", inc_targets),
            ("Incomplete port checks", inc_ports),
            ("Incomplete offensive sweeps", inc_sweeps),
            ("Incomplete internal host checks", inc_internal),
        ]:
            if items:
                print(f"[-] {label} ({len(items)}):", file=sys.stderr)
                for item in items[:15]:
                    print(f"    - {item}", file=sys.stderr)
        sys.exit(1)

    print("[+] 100% offensive infrastructure coverage gate passed.")
    sys.exit(0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify 100% infra coverage in coverage_plan.json")
    parser.add_argument("coverage_plan", help="Path to session-<runId>/coverage_plan.json")
    args = parser.parse_args()
    verify(args.coverage_plan)
