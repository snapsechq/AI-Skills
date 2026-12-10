#!/usr/bin/env python3
"""
Context Parser for Web Application Security Skill
Reads execution context (context.json or context-<runId>.json), normalizes target URL,
scope, credentials, and initializes session workspace.
"""

import sys
import os
import json
import re

def parse_context(context_path):
    if not os.path.exists(context_path):
        print(f"[parse_context] Error: Context file not found at {context_path}", file=sys.stderr)
        sys.exit(1)

    try:
        with open(context_path, "r", encoding="utf-8") as f:
            ctx = json.load(f)
    except Exception as e:
        print(f"[parse_context] Error parsing context JSON: {e}", file=sys.stderr)
        sys.exit(1)

    org_id = ctx.get("orgId") or ctx.get("org_id") or "default_org"
    run_id = ctx.get("runId") or ctx.get("run_id") or "manual_run"
    pentest_id = ctx.get("pentestId") or ctx.get("pentest_id") or "default_pentest"
    scan_id = ctx.get("scanId") or ctx.get("scan_id") or run_id

    # Extract target URL
    target_url = ctx.get("target_url") or ctx.get("targetUrl") or ctx.get("url") or ctx.get("domain") or ""
    
    # Check context.text if target_url not in standard fields
    if not target_url and isinstance(ctx.get("text"), str):
        url_match = re.search(r"https?://[^\s,]+", ctx["text"])
        if url_match:
            target_url = url_match.group(0).rstrip("/")

    # Check pentest_config if available
    pentest_config = ctx.get("pentest_config") or {}
    if not target_url and isinstance(pentest_config, dict):
        target_url = pentest_config.get("target_url") or pentest_config.get("url") or pentest_config.get("domain") or ""

    if not target_url:
        print("[parse_context] Warning: No target URL identified in context.", file=sys.stderr)

    credentials = ctx.get("credentials") or pentest_config.get("credentials") or {}
    scope = ctx.get("scope") or ([target_url] if target_url else [])
    instructions = (
        ctx.get("instructions")
        or pentest_config.get("instructions")
        or ctx.get("notes")
        or ""
    )

    session_dir = f"./session-{run_id}"
    os.makedirs(session_dir, exist_ok=True)
    os.makedirs("./artifacts", exist_ok=True)

    normalized_info = {
        "orgId": org_id,
        "runId": run_id,
        "pentestId": pentest_id,
        "scanId": scan_id,
        "target_url": target_url,
        "credentials": credentials,
        "scope": scope,
        "instructions": instructions,
        "session_dir": session_dir
    }

    staged_context_file = os.path.join(session_dir, "normalized_context.json")
    with open(staged_context_file, "w", encoding="utf-8") as f:
        json.dump(normalized_info, f, indent=2)

    # Generate coverage_plan.json enforcing 100% domain + endpoint coverage
    domains = [
        ("recon", "skills/web-recon-and-crawler.md"),
        ("injection", "skills/xss-and-injection-testing.md"),
        ("auth_session", "skills/auth-and-session-security.md"),
        ("headers_misconfig", "skills/headers-and-misconfigurations.md"),
        ("business_logic_races", "skills/hunt-business-logic-and-races.md"),
        ("graphql_grpc_ws", "skills/hunt-graphql-grpc-and-websockets.md"),
        ("frameworks_ai", "skills/hunt-frameworks-and-ai-apps.md"),
    ]
    coverage_plan = {
        "target_url": target_url,
        "scope": scope,
        "domain_checks": [
            {
                "domain": dom,
                "skill_guide": guide,
                "status": "pending",
                "findings_count": 0,
                "evidence": "",
            }
            for dom, guide in domains
        ],
        "endpoint_checks": (
            [
                {
                    "endpoint": target_url,
                    "method": "GET",
                    "status": "pending",
                    "findings_count": 0,
                    "evidence": "",
                }
            ]
            if target_url
            else []
        ),
    }
    with open(os.path.join(session_dir, "coverage_plan.json"), "w", encoding="utf-8") as f:
        json.dump(coverage_plan, f, indent=2)

    # Initialize was_test_plan.md & was_test_checklist.md
    plan_md = f"""# Web Application Security Test Plan
- **Run ID**: {run_id}
- **Org ID**: {org_id}
- **Pentest ID**: {pentest_id}
- **Target URL**: {target_url}
- **Scope**: {json.dumps(scope)}
- **Custom Instructions**: {instructions or "None"}

## Objectives
1. Crawl all routes, forms, JS bundles, and APIs using Obscura (`obscura fetch`, `obscura scrape`, `obscura serve` + CDP).
2. Populate every discovered endpoint into `coverage_plan.json` (`endpoint_checks`).
3. Test every endpoint across all 4 OWASP domains (no sampling, no shortcuts).
4. Pass `python3 scripts/verify_was_coverage.py {session_dir}/coverage_plan.json` before output validation.
"""
    with open(os.path.join(session_dir, "was_test_plan.md"), "w", encoding="utf-8") as f:
        f.write(plan_md)

    checklist_md = f"""# Web Application Assessment Checklist
- [ ] Verify target accessibility with `obscura fetch {target_url or '<TARGET_URL>'} --dump html --wait-until networkidle2`
- [ ] Crawl all SPA routes, forms, and APIs via `obscura serve` + CDP and register them in `coverage_plan.json`
- [ ] Execute `skills/web-recon-and-crawler.md`
- [ ] Execute `skills/xss-and-injection-testing.md` across every endpoint
- [ ] Execute `skills/auth-and-session-security.md` across every endpoint
- [ ] Execute `skills/headers-and-misconfigurations.md` across every endpoint
- [ ] Pass `python3 scripts/verify_was_coverage.py {session_dir}/coverage_plan.json`
- [ ] Output `artifacts/results.json` and pass `python3 scripts/validate_results.py artifacts/results.json`
"""
    with open(os.path.join(session_dir, "was_test_checklist.md"), "w", encoding="utf-8") as f:
        f.write(checklist_md)

    print(f"[parse_context] Staged normalized context, coverage_plan.json, was_test_plan.md, and was_test_checklist.md in {session_dir}")
    print(f"[parse_context] Target URL: {target_url}")
    print(f"[parse_context] Run ID: {run_id} | Pentest ID: {pentest_id}")
    return normalized_info

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 parse_context.py <path_to_context.json>", file=sys.stderr)
        sys.exit(1)

    parse_context(sys.argv[1])

