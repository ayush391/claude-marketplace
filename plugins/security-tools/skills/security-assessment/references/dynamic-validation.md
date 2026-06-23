# Optional: Dynamic Validation (opt-in only)

Converts high-confidence STATIC findings into DEMONSTRATED ones with captured
request/response evidence. Only run when the user explicitly enabled it in
Phase 0 and the rules of engagement below are satisfied.

## Rules of engagement (all must hold)
- **Explicit authorization** from someone who owns the system, in writing/chat.
- **A non-production target** (local, staging, or a dedicated test env). Do NOT
  touch production unless the user insists, owns it, and accepts the risk — and
  even then, only non-destructive reads.
- **Non-destructive by default.** Demonstrate read/access findings (e.g. read
  data you shouldn't). Do NOT actually delete/corrupt data to "prove" a
  destructive finding — show the request is *accepted/authorized* (e.g. a dry-run,
  a scoped test record you created, or the permission check passing) rather than
  detonating it. Get separate explicit sign-off before any destructive PoC.
- **Scoped to your own test artifacts.** Create throwaway accounts/records; never
  exfiltrate or expose real users' PII in the report — redact it.

## What to validate (priority order)
1. Broken access control: obtain an attacker-controlled role token, then issue
   the exact query/request the static finding predicts (e.g. read-all-users,
   delete-campaign authorization), and capture the response.
2. Auth issuance: show a token is granted without verification.
3. Injection/SSRF/upload: demonstrate the unsafe behavior against the test env
   with a benign payload (e.g. an SVG with an inert marker, a request to a
   controlled internal echo endpoint).

## How
- Reproduce the minimal request: `curl`/`httpie` with the captured token, or the
  app's own GraphQL/REST endpoint. Prefer the same client the app uses.
- Capture: the request (method, path, headers minus secrets, body), the response
  status + relevant body (redact real PII), and a one-line interpretation.
- Stop at proof. One clear PoC per finding is enough.

## Recording in the report
- Move validated findings' confidence to "Demonstrated".
- Add a short "Evidence" block per validated finding: sanitized request/response.
- In §Limitations, list which findings were dynamically validated vs. which
  remain static-only.

## Safety stop
If any action would be irreversible, affect other users, hit production, or
exceed the authorized scope — stop and ask the user. Evidence is never worth
causing an incident.
