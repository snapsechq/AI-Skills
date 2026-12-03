#!/usr/bin/env python3
"""
httpx.py
Probes a list of subdomains over HTTPS/HTTP and returns basic HTTP metadata
(status_code, title, response_length, server, redirect, headers) as a JSON array.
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
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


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


def extract_title(body_bytes):
    text = body_bytes.decode("utf-8", errors="ignore")
    match = TITLE_RE.search(text)
    if not match:
        return None
    cleaned = re.sub(r"\s+", " ", html.unescape(match.group(1))).strip()
    return cleaned or None


def probe_subdomain(subdomain, timeout=5):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    last_error = None
    for url in build_candidate_urls(subdomain):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                body = resp.read()
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return {
                    "subdomain": subdomain,
                    "url": resp.geturl(),
                    "live": True,
                    "status_code": resp.getcode(),
                    "title": extract_title(body),
                    "response_length": len(body),
                    "content_type": headers.get("content-type"),
                    "server": headers.get("server"),
                    "headers": headers,
                }
        except urllib.error.HTTPError as e:
            body = e.read()
            headers = {k.lower(): v for k, v in e.headers.items()}
            return {
                "subdomain": subdomain,
                "url": e.geturl() or url,
                "live": True,
                "status_code": e.code,
                "title": extract_title(body),
                "response_length": len(body),
                "content_type": headers.get("content-type"),
                "server": headers.get("server"),
                "headers": headers,
            }
        except Exception as e:
            last_error = str(e)

    return {
        "subdomain": subdomain,
        "url": None,
        "live": False,
        "status_code": None,
        "title": None,
        "response_length": 0,
        "content_type": None,
        "server": None,
        "headers": {},
        "error": last_error,
    }


def main():
    parser = argparse.ArgumentParser(description="Fetch basic HTTP info for a list of subdomains")
    parser.add_argument("--subdomains", nargs="+", required=True, help="List of subdomains (space or comma separated)")
    parser.add_argument("--timeout", type=int, default=5, help="Request timeout in seconds (default: 5)")
    parser.add_argument("--workers", type=int, default=10, help="Concurrent workers (default: 10)")
    args = parser.parse_args()

    targets = parse_subdomains(args.subdomains)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda s: probe_subdomain(s, args.timeout), targets))

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
