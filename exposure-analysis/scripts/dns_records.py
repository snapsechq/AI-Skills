#!/usr/bin/env python3
"""
dns_records.py
Resolves DNS records (A, AAAA, CNAME, MX, TXT, NS) for a list of subdomains
and outputs a JSON array with one object per subdomain.
"""

import argparse
import concurrent.futures
import json
import shutil
import socket
import subprocess

DEFAULT_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS"]


def parse_subdomains(values):
    items = []
    for v in values:
        for part in v.split(","):
            s = part.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
            if s and s not in items:
                items.append(s)
    return items


def query_with_dig(subdomain, rtype, timeout=5):
    try:
        proc = subprocess.run(
            ["dig", "+short", subdomain, rtype],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            return []
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except Exception:
        return []


def query_with_socket(subdomain, rtype):
    family = socket.AF_INET if rtype == "A" else socket.AF_INET6 if rtype == "AAAA" else None
    if family is None:
        return []
    try:
        infos = socket.getaddrinfo(subdomain, None, family, socket.SOCK_STREAM)
        return sorted({info[4][0] for info in infos})
    except Exception:
        return []


def resolve_subdomain(subdomain, record_types, use_dig, timeout=5):
    records = {}
    for rtype in record_types:
        rtype_up = rtype.upper()
        if use_dig:
            records[rtype_up] = query_with_dig(subdomain, rtype_up, timeout)
        else:
            records[rtype_up] = query_with_socket(subdomain, rtype_up)

    return {
        "subdomain": subdomain,
        "records": records,
    }


def main():
    parser = argparse.ArgumentParser(description="Resolve DNS records for a list of subdomains")
    parser.add_argument("--subdomains", nargs="+", required=True, help="List of subdomains (space or comma separated)")
    parser.add_argument("--types", nargs="+", default=DEFAULT_TYPES, help="DNS record types to query (default: A AAAA CNAME MX TXT NS)")
    parser.add_argument("--timeout", type=int, default=5, help="Query timeout in seconds (default: 5)")
    parser.add_argument("--workers", type=int, default=10, help="Concurrent workers (default: 10)")
    args = parser.parse_args()

    targets = parse_subdomains(args.subdomains)
    use_dig = shutil.which("dig") is not None

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(lambda s: resolve_subdomain(s, args.types, use_dig, args.timeout), targets))

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
