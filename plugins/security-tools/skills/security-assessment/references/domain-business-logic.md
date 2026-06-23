# Domain: Business logic, race conditions, workflow integrity

The bugs generic scanners miss: legitimate functionality manipulated to an
unintended outcome. No injection, no XSS — the code does exactly what it says,
and that's the problem. These are usually **project-specific** and high-value;
spend real time here. Distilled from OWASP Business Logic Testing guidance.

## Race conditions / TOCTOU
- Flag: a check and the action it guards are not atomic — `if balance >= amount`
  then later `balance -= amount`; stock/quota/credit checks followed by a write;
  "claim once" coupons/invites read-then-write without a lock. Concurrent requests
  double-spend, oversell, or over-redeem.
- Safe: DB-level locking (`SELECT ... FOR UPDATE`), atomic decrement
  (`UPDATE ... SET stock = stock - 1 WHERE stock >= 1`), unique constraints,
  or a transaction with the check inside it.
- Reachability matters: only exploitable if an attacker can fire concurrent
  requests at the endpoint (usually yes for authenticated users).

## Workflow / state-machine bypass
- Flag: multi-step flows (verify → set-password → complete; cart → pay → ship;
  KYC → withdraw) where each step does NOT assert the prior state server-side.
  Attacker calls step N directly, skipping N-1. Look for steps that trust a
  client-passed "step"/"status" field instead of stored state.
- Safe: server-side state stored per entity; each transition validates the
  current state and rejects illegal jumps; a defined allowed-transition map.

## Trusting client-supplied values that should be server-derived
- **Price / amount / total** taken from the request body (`request.json['price']`)
  instead of recomputed server-side from the cart + current DB prices → buy for
  any price. Always recalculate server-side; never trust a client total.
- **Identity / ownership** from a hidden field or body param (`user_id`,
  `account_id`, `org_id`) instead of the authenticated session → overlaps with
  IDOR (see `domain-authorization.md`); flag here when it drives a *business*
  action (transfer, refund, role change).
- **Quantity / discount** unbounded or negative → negative quantity = refund,
  stacked/duplicate discount codes drive totals below zero. Enforce ranges, cap
  discounts, dedupe codes, mark single-use codes consumed atomically.

## Numeric & financial integrity
- Money in `float` → precision loss and rounding abuse; expect `Decimal`/integer
  cents. Flag `float`-typed price/amount/balance handling.
- Missing bounds → integer overflow/underflow, negative totals. Validate ranges.

## Idempotency / replay
- State-changing or money-moving endpoints with no idempotency key → a retried or
  replayed request charges/transfers/issues twice. Flag payment, transfer, and
  "redeem" endpoints that don't dedupe by an idempotency key or natural unique key.

## Time-based logic
- Expiry/eligibility checked against **application** time the client can influence,
  or against a value the client sends, instead of DB/server time. Use server time.

## Rate / velocity on sensitive business actions
- Not generic "add rate limiting" noise (see methodology) — flag only where the
  ABSENCE enables a concrete attack: password-reset / OTP / login brute-force,
  invite or referral abuse, money-transfer velocity. Tie to an exploit scenario.

## Reporting
State the unintended outcome concretely (oversell, double-spend, buy-for-$0,
skip-verification) and the exact race window or missing server-side check. A
business-logic finding without a concrete abuse scenario is just a code smell —
hold it to the same exploit-scenario bar as everything else.
