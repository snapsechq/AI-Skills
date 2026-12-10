# Offensive Web Red-Team Mindset & Anti-Throttling Discipline

Adapted from `redteam-mindset`. Load this at the start of every web engagement and whenever hitting a WAF, rate limit, or defended endpoint.

## 1. Core Directives
- **Coverage Over Cost/Time:** Never optimize for fewer requests, fewer tokens, or shorter runtimes. Exhaust every applicable check on every discovered route, form, and API endpoint.
- **"Stop at PoC" = Stop Escalating, Never Stop Testing:** Once you prove bug class X on an endpoint (e.g., IDOR on `id=1` or reflected XSS), stop escalating *that single finding* (no mass PII dumping)—then immediately test classes Y and Z on the same endpoint and all remaining endpoints.
- **Breadth of Coverage, Not Depth of Theft:** Proving an access/exfil flaw requires only minimal proof (1–3 non-sensitive records or `totalCount`), never bulk user extraction.

## 2. Self-Throttling Anti-Patterns to Eliminate
1. **Stopping at the first `401`/`403`:** Run all 12+ auth-bypass classes (`X-Forwarded-For`, `X-Original-URL`, method tampering, `/..;/`, JWT `alg=none`, mass assignment).
2. **Leaving Anomalies Unchased:** Constant tokens, `robots.txt` `Disallow` lines, `sitemap.xml` entries, and large `404` soft-404 bodies are active leads—probe every one.
3. **Partial OpenAPI / GraphQL Testing:** If Swagger/OpenAPI or GraphQL schema is exposed, test **every** endpoint/mutation, not 2–3 samples.
4. **Retracting on Single Transient Failure:** If a payload stops working mid-run, diff the response and test alternative encodings/contexts before declaring false positive.
5. **Sister-Endpoint Blindness:** When a flaw is found on `/api/v1/orders`, immediately test `/api/v1/invoices`, `/api/v1/users`, and `/api/v2/...`.
