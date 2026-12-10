# Authentication, Session Management & Access Control Testing (Obscura)

Test all authentication flows, session tokens, and authorization boundaries using **Obscura** (`--storage-dir` / `obscura serve` + CDP).

## 1. Automated Login & Persistent Session via Obscura
When credentials are provided in `normalized_context.json`:
1. Start `obscura serve --port 9222 --storage-dir ./session-<runId>/obscura_storage` and connect Playwright/Puppeteer.
2. Navigate to `<LOGIN_URL>`, fill username/password, submit, and confirm authenticated state (redirect/dashboard/user profile).
3. Subsequent `obscura fetch` calls using `--storage-dir ./session-<runId>/obscura_storage` automatically reuse the authenticated cookies and `localStorage`.

## 2. Cookie & Token Security Flags
Inspect all cookies set after authentication:
```bash
obscura fetch <TARGET_URL> --storage-dir ./session-<runId>/obscura_storage --dump cookies
```
Verify for every session/auth cookie:
- **`HttpOnly`**: Must be `true` (prevents `document.cookie` theft via XSS).
- **`Secure`**: Must be `true` on HTTPS origins.
- **`SameSite`**: Must be `Lax` or `Strict` (unless justified).
- **JWT Inspection:** If `localStorage` or cookies contain a JWT (`eyJ...`), decode header/payload via `--eval` and check for `alg: none`, weak secrets, missing expiration (`exp`), or sensitive claims.

## 3. Access Control (IDOR / BOLA, BFLA, Privilege Escalation)
- **IDOR / BOLA:** Replay captured `/api/.../<id>` requests with another user's ID or without auth; verify if unauthorized tenant/user data is returned.
- **BFLA / Vertical Privilege Escalation:** Replay admin-only endpoints (`/api/admin/...`, `/users`, `DELETE`/`PUT` actions) using a standard user session or unauthenticated session.
- **Mass Assignment:** Submit extra privileged fields (`"role": "admin"`, `"isAdmin": true`) in registration/profile-update JSON bodies.

## 4. CSRF & Session Lifecycle
- **CSRF:** Verify state-changing `POST`/`PUT`/`DELETE` requests enforce unpredictable anti-CSRF tokens or `SameSite=Strict/Lax` + custom headers.
- **Session Invalidation:** Confirm session tokens are invalidated server-side after logout (replay captured cookie/JWT after logout).

## 5. Offensive Auth, Token & Identity Attacks (`hunt-auth-bypass`, `hunt-jwt-crypto`, `hunt-oauth`, `hunt-saml`, `hunt-ato`, `hunt-mfa-bypass`)
- **12-Class Auth Bypass (`hunt-auth-bypass`):** Never stop at the first `401`/`403`. Test `X-Forwarded-For: 127.0.0.1`, `X-Original-URL`, `X-Rewrite-URL`, HTTP method tampering (`GET`/`POST`/`HEAD`/`PATCH`), path normalization (`/admin/..;/`), trailing slashes, and JSON parser confusion.
- **JWT Attacks (`hunt-jwt-crypto`):** Test `alg: none`, `RS256`->`HS256` public-key confusion, weak HMAC secrets, `kid` path traversal/SQLi, `jku`/`x5u` SSRF, and missing `aud`/`exp` validation.
- **OAuth / SAML (`hunt-oauth`, `hunt-saml`):** Test OAuth `redirect_uri` open-redirect/prefix bypass, missing `state` (login CSRF), token leakage in `Referer`; test SAML XML signature wrapping, comment injection (`user@evil.com<!--@corp.com-->`), and ACS replay.
- **ATO, Forgot-Password & MFA Bypass (`hunt-ato`, `hunt-forgot-password`, `hunt-mfa-bypass`):** Test host-header poisoning on password reset links, reset token leakage in response/URL, predictable OTPs, MFA step-skipping (navigating directly to `/dashboard` after step 1), and response manipulation (`{"verified":false}` -> `true`).
- **Open Redirect & Captcha Bypass (`hunt-open-redirect`, `hunt-captcha-bypass`):** Test `?next=`, `?redirect=`, `?returnUrl=` for `https://evil.com` or `//evil.com`; test reusing solved CAPTCHA tokens or omitting the CAPTCHA parameter.
