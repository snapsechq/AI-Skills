#!/usr/bin/env python3
"""
verify_coverage.py
Verifies that 100% of assets and existing exposures in coverage_plan.json
have reached a terminal verified status before final output generation.
"""

import argparse
import json
import sys
from pathlib import Path

TERMINAL_ASSET_STATUSES = {
    "tested_no_exposure",
    "finding_confirmed",
    "existing_exposure_verified",
    "unreachable_verified",
}

TERMINAL_EXPOSURE_STATUSES = {
    "verified_unchanged",
    "enriched",
    "escalated_to_critical",
}


def verify(plan_path):
    p = Path(plan_path)
    if not p.exists():
        print(f"[-] Error: Coverage plan not found: {plan_path}", file=sys.stderr)
        sys.exit(1)

    with open(p, "r", encoding="utf-8") as f:
        plan = json.load(f)

    assets = plan.get("assets", [])
    exposures = plan.get("existing_exposures", [])

    incomplete_assets = [
        a for a in assets if a.get("status") not in TERMINAL_ASSET_STATUSES
    ]
    incomplete_exposures = [
        e for e in exposures
        if e.get("status") not in TERMINAL_EXPOSURE_STATUSES
        or not e.get("web_ui_checked")
        or not e.get("schema_enrichment_checked")
    ]

    total_a = len(assets)
    done_a = total_a - len(incomplete_assets)
    pct_a = (done_a / total_a * 100.0) if total_a else 100.0

    total_e = len(exposures)
    done_e = total_e - len(incomplete_exposures)
    pct_e = (done_e / total_e * 100.0) if total_e else 100.0

    print(f"[*] Asset Coverage: {done_a}/{total_a} ({pct_a:.1f}%)")
    print(f"[*] Existing Exposure Coverage: {done_e}/{total_e} ({pct_e:.1f}%)")

    if incomplete_assets or incomplete_exposures:
        if incomplete_assets:
            print(f"[-] Incomplete assets ({len(incomplete_assets)}):", file=sys.stderr)
            for a in incomplete_assets[:15]:
                print(f"    - {a.get('id')} ({a.get('type')}: {a.get('value')}) [status={a.get('status')}]", file=sys.stderr)
        if incomplete_exposures:
            print(f"[-] Incomplete existing exposures ({len(incomplete_exposures)}):", file=sys.stderr)
            for e in incomplete_exposures[:15]:
                print(f"    - {e.get('id')} ({e.get('title')}) [status={e.get('status')}, web_ui={e.get('web_ui_checked')}]", file=sys.stderr)
        sys.exit(1)

    print("[+] 100% coverage gate passed.")
    sys.exit(0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify 100% coverage in coverage_plan.json")
    parser.add_argument("coverage_plan", help="Path to session-<session_id>/coverage_plan.json")
    args = parser.parse_args()
    verify(args.coverage_plan)
