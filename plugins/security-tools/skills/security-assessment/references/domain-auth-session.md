# Domain: Authentication & Session Management

How identity is established and protected. A weakness here often makes every
authz control moot (anyone can become a "valid" user).

## Token / credential issuance (the high-impact check)
- **Is identity verified before a token is issued?** Trace the login/signup/
  token endpoint. If a session/JWT is handed out for an unverified email, an
  unauthenticated request, or a guessable value → the resulting role is
  attacker-controlled. Feed this back into the trust model; it can turn many
  "user-only" findings into unauthenticated ones.
- Rate limiting / anti-automation on login, signup, token, password-reset, OTP.
  Absence → credential stuffing, account enumeration, mass account creation, abuse.
- Account enumeration: different responses/timing for valid vs invalid users.
- Consent integrity: marketing/`opt_in` set for an email the requester didn't prove they own.

## JWT
- **Signing secret** from env/secret store (OK) vs hardcoded in source (Critical).
- **Algorithm**: explicit, not `none`. Watch HS/RS confusion (verifying an
  RS256-intended token with a public key as an HMAC secret). Library that pins
  the alg on verify is good.
- **Expiry** set and reasonable; refresh handling. Over-long admin sessions (e.g.
  30 days) are a hardening note.
- **Claims**: role/user-id come from the server at issuance, never from a client
  field. Verify signature is actually checked on every protected request.

## Sessions & cookies
- Session cookie flags: `HttpOnly`, `Secure` (in prod), `SameSite` (Lax/Strict).
- Session fixation: rotate session id on privilege change/login.
- Logout invalidates server-side; idle/absolute timeout.
- **Token exposed to JS**: storing a bearer token in `localStorage`, or an API
  that returns an `HttpOnly` cookie's value back to script, negates HttpOnly —
  any XSS then steals it. Note as defense-in-depth (Low) unless an XSS path exists.

## Passwords
- Hashing: bcrypt/scrypt/argon2 with salt. Flag md5/sha1/plaintext/unsalted.
- Reset flow: tokens single-use, expiring, unguessable (`secrets`/CSPRNG, not
  `Math.random`); reset doesn't leak account existence; token tied to the user.
- Password change requires current password / re-auth; doesn't wipe unrelated
  account state.

## MFA / OAuth (if present)
- OAuth `state` parameter validated (CSRF on the callback).
- Redirect URI allowlisted (no open redirect in the callback).
- ID-token signature + audience + issuer validated.

## Reporting
Tie auth weaknesses back to blast radius: "unverified token issuance" is Medium
on its own but is the multiplier that makes downstream IDOR/authz findings
trivially reachable — say so explicitly in the report.
