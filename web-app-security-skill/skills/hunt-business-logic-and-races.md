# Hunt: Business Logic, Race Conditions & Exceptional Conditions

Adapted from `hunt-business-logic`, `hunt-race-condition`, and `hunt-exceptional-conditions`.

## 1. Business Logic Flaws (`hunt-business-logic`)
- **Numeric & Currency Tampering:** Submit negative quantities (`-1`), `0`, `0.001`, or integer-overflow values in cart/transfer/refund/subscription APIs.
- **Price / Discount / Role Manipulation:** Tamper client-supplied `price`, `total`, `discount`, `currency`, or `tier` fields in checkout/upgrade payloads.
- **Workflow Step Skipping:** Jump directly from step 1 (e.g., `/checkout/init`) to step 3 (`/checkout/confirm`) without completing payment/verification.
- **Coupon & Referral Abuse:** Re-apply single-use promo codes with case variations (`SAVE20` vs `save20`), whitespace, or multiple accounts.

## 2. Race Conditions / TOCTOU (`hunt-race-condition`)
- **High-Value Targets:** Coupon/voucher redemption, balance transfers/withdrawals, gift-card claims, 2FA/OTP brute-force, vote/like limits, and seat/inventory reservation.
- **Testing Method:** Send 15–30 concurrent identical requests in parallel (via `asyncio`/`aiohttp`, `curl --parallel`, or Playwright `Promise.all` inside `obscura serve` + CDP) and check if single-use limits or balance checks are bypassed.

## 3. Exceptional Conditions (`hunt-exceptional-conditions`)
- Send malformed types (`[]`, `{}`, `null`, `"NaN"`, `1e309`, oversized strings) to state-changing endpoints to test fail-open auth/payment checks or unhandled exception leaks.
