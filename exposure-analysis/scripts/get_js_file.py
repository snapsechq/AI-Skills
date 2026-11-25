#!/usr/bin/env python3
"""
get_js_file.py
Fetches HTML pages for a list of subdomains and extracts all referenced JavaScript
file URLs (<script src="...">), returning a JSON array with one object per asset.
"""

import argparse
import concurrent.futures
import html
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "ASM-Validation-Agent/1.0"
SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))""",
    re.IGNORECASE,
)


def parse_subdomains(values):
    items = []
    for v in values:
        for part in v.split(","):
            s = part.strip()
            if s and s not in items:
                items.append(s)
    return items


def build_candidate_urls(target):
    if target.startswith(("http://", "https://")):
        return [target]
    clean = target.strip("/")
    return [f"https://{clean}", f"http://{clean}"]


def extract_js_urls(base_url, body_bytes):
    text = body_bytes.decode("utf-8", errors="ignore")
    seen = set()
    js_files = []
    for match in SCRIPT_SRC_RE.finditer(text):
        raw_src = match.group(1) or match.group(2) or match.group(3)
        if not raw_src:
            continue
        resolved = urllib.parse.urljoin(base_url, html.unescape(raw_src.strip()))
        if resolved not in seen:
            seen.add(resolved)
            js_files.append(resolved)
    return js_files


def fetch_js_for_subdomain(subdomain, timeout=5):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    last_error = None
    for url in build_candidate_urls(subdomain):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                final_url = resp.geturl()
                js_files = extract_js_urls(final_url, resp.read())
                return {
                    "subdomain": subdomain,
                    "url": final_url,
                    "status_code": resp.getcode(),
                    "js_count": len(js_files),
                    "js_files": js_files,
                }
        except urllib.error.HTTPError as e:
            final_url = e.geturl() or url
            js_files = extract_js_urls(final_url, e.read())
            return {
                "subdomain": subdomain,
                "url": final_url,
                "status_code": e.code,
                "js_count": len(js_files),
                "js_files": js_files,
            }
        except Exception as e:
            last_error = str(e)

    return {
        "subdomain": subdomain,
        "url": None,
        "status_code": None,
        "js_count": 0,
        "js_files": [],
        "error": last_error,
    }


def main():
    parser = argparse.ArgumentParser(description="Extract JavaScript file URLs used by a list of subdomains")
    parser.add_argument("--subdomains", nargs="+", required=True, help="List of subdomains (space or comma separated)")
    parser.add_argument("--timeout", type=int, default=5, help="Request timeout in seconds (default: 5)")
    parser.add_argument("--workers", type=int, default=10, help="Concurrent workers (default: 10)")
    args = parser.parse_args()

    targets = parse_subdomains(args.subdomains)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda s: fetch_js_for_subdomain(s, args.timeout), targets))

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
