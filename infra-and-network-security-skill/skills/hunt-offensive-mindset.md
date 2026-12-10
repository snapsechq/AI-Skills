# Offensive Red-Team Mindset & Anti-Throttling Discipline

Adapted from `redteam-mindset`. Load this at the start of every engagement and whenever hitting a defended target, WAF, or rate limit.

## 1. Core Directives
- **Coverage Over Cost/Time:** Never optimize for fewer requests, fewer tokens, or shorter runtimes. Exhaust every applicable check on every live host and open port.
- **"Stop at PoC" = Stop Escalating, Never Stop Testing:** When you confirm bug class X (e.g., unauthenticated Redis or IDOR), do not dump production databases or alter data—stop escalating class X, record the minimal proof, and immediately run classes Y and Z on the same host and all remaining hosts.
- **Breadth of Coverage, Not Depth of Theft:** Proving an access/exfil flaw requires only minimal proof (e.g., `id`, `hostname`, banner, or 1–3 non-sensitive records)—never mass-exfiltrate customer PII.

## 2. Self-Throttling Anti-Patterns to Eliminate
1. **Stopping after 1st 401/403:** Test all bypass vectors (header tricks `X-Forwarded-For`/`X-Original-URL`, HTTP method tampering, path normalization `/..;/`, protocol downgrade, default creds).
2. **Leaving Anomalies Unchased:** Constant tokens, internal hostnames in headers/certs/NTLM, `robots.txt` `Disallow` entries, and soft-404s (large 404 bodies) are active leads—probe every one.
3. **Partial Spec Testing:** If Swagger/OpenAPI or WSDL is exposed, enumerate and test **every** endpoint, not just 2–3 samples.
4. **Retracting on Single Transient Failure:** If a probe stops working mid-run (WAF/rate-limit/hotfix), diff the response and test alternative encodings/vectors before declaring false positive.
5. **Sister-Host Blindness:** When a vulnerability or weak credential is found on Host A, immediately test the same pattern across all sister hosts B, C, D in scope.

## 3. Complete Per-Host Cadence
For every live host before marking it complete:
- Full TCP/UDP port & banner coverage + OS/service fingerprinting.
- All applicable service-specific & `hunt-*` modules executed.
- On every HTTP/HTTPS port: top-100 sensitive paths (`.git`, `.env`, `/actuator`, `/metrics`, `/debug/pprof`, `/swagger-ui`, `robots.txt`), JS bundle secret/route grep, source-map checks, and injection/SSRF/auth checks.
