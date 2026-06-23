# Methodology: confidence, severity, and what NOT to flag

Read this before reporting anything. Distilled inline from prior art (not
referenced as a dependency): the confidence/severity/do-not-flag rubric follows
the **OWASP Cheat Sheet Series**; the triage discipline (noise-class excludes,
final filtering pass, exploit-scenario + >80% bar) is from
**`anthropics/claude-code-security-review`**; the extra domain taxonomy
(business-logic, LLM prompt injection) is from **`getsentry/skills` →
`security-review`**. Verified against the real sources, June 2026.

## Research vs. report
- **Research** the entire codebase to build confidence (trace data flow, find
  validation, check config, understand framework protections).
- **Report** only what you have confirmed is exploitable after that research.
- Do NOT report on pattern matches alone. A `grep` hit is a lead, not a finding.

## Confidence levels
| Level | Criteria | Action |
|---|---|---|
| **High** | Vulnerable pattern + attacker-controlled input/role confirmed by data-flow | Report with severity |
| **Medium** | Vulnerable pattern, but source or reachability unclear | "Needs verification" list |
| **Low** | Theoretical, best-practice, defense-in-depth only | Do not report (or a brief hardening note) |

**The exploitability bar:** only flag an issue where you are **>80% confident a
real attacker could actually exploit it** given the trust model. If you cannot
write a concrete *exploit scenario* (who, with what access, sends what, to get
what), it is not yet a finding — it is a lead to investigate or drop. Every
reported finding MUST carry an exploit scenario; this single requirement
eliminates most false positives.

## Severity
| Severity | Meaning | Examples |
|---|---|---|
| **Critical** | Direct, severe, little/no auth required | RCE, SQLi to data, auth bypass, broken-access-control exposing all PII, anonymous destructive writes, hardcoded prod secret |
| **High** | Exploitable with conditions, significant impact | Stored XSS, IDOR to sensitive data, SSRF to internal, unrestricted upload, privilege escalation |
| **Medium** | Specific conditions, moderate impact | Reflected XSS, CSRF on state change, path traversal (scoped), sensitive info disclosure |
| **Low** | Defense-in-depth, minimal direct impact | Missing security headers, verbose errors, long session lifetime, weak alg in non-critical use |

Severity is about **impact + reachability**, not how clever the bug is. A
`filter: {}` on a PII table reachable by `anonymous` is Critical even though it's
"just config".

## Is the input attacker-controlled?
| Attacker-controlled (investigate) | Server-controlled (usually safe) |
|---|---|
| `request.query/body/params/headers/cookies` | `settings.X`, `app.config[X]`, env vars |
| URL path segments (`/users/<id>`) | Hardcoded constants, internal URLs from config |
| File uploads (content + filename) | Signed/verified session data |
| **DB rows written by other users** | DB content from admin/system only |
| Any token issued without verification (self-signup) | Framework-validated identity |
| WebSocket / queue messages | |

Treat **any role obtainable without identity verification** (anonymous,
open signup, "get a token with just an email") as fully attacker-controlled.

## Do NOT flag (false-positive guard)
- Test files, dead/commented code, docs — unless reviewing them specifically.
- Server-controlled values (config/env/constants) treated as if user input.
- Framework-auto-mitigated patterns UNLESS the escape hatch is used:
  - React `{var}` safe; flag `dangerouslySetInnerHTML={{__html: userInput}}`.
  - Vue `{{ }}` safe; flag `v-html="userInput"`.
  - Django `{{ var }}` safe; flag `|safe`, `mark_safe(userInput)`, `autoescape off`.
  - ORM `.filter(id=x)` / parameterized `cursor.execute("...%s",(x,))` safe;
    flag `.raw()/.extra()/RawSQL` or string-built SQL/GraphQL.
- Weak hash (md5/sha1) for non-security use (checksums, cache keys) — only flag
  for passwords/tokens/signatures.
- `Math.random()`/`random.random()` for non-security use — flag only for
  tokens/secrets/password reset.
- Code reachable only after trusted authentication — note the auth requirement
  instead of flagging as anonymous-exploitable. (But verify the auth is real:
  an unverified self-signup token is NOT trusted auth.)

## Always flag (when input is attacker-controlled)
- `eval`/`exec`/`new Function`/`pickle.loads`/`yaml.load`(unsafe)/Java deserialize
- `child_process.exec`/`os.system`/`shell=True` with user input
- String-interpolated SQL or GraphQL with user input
- DOM/React/Vue raw-HTML sinks with user input
- Hardcoded credentials/keys committed to the repo (verify git-tracked, not a placeholder)

## Noise classes: deprioritize, don't pad
Some classes are pure noise in a change-focused PR review and are often hard-
excluded there (DoS / resource exhaustion, generic "add rate limiting", resource/
memory leaks, generic open-redirect, RegEx-DoS). In a **comprehensive** assessment
these are *in scope* but are almost always **Low/Medium** and must never dominate
the report:
- Report them only with a concrete impact + exploit scenario (e.g. unauthenticated
  account-creation flood that is a real abuse vector, not "an endpoint lacks a
  rate limit"). A bare "no rate limit" with no demonstrated impact → omit.
- Memory-safety bugs (buffer/UAF/OOB) matter only in memory-unsafe languages
  (C/C++/unsafe Rust/cgo); ignore the category for managed languages.
- Never let these crowd out the access-control and injection findings that carry
  the real risk.

## Final filtering pass (before writing the report)
After collecting candidates, do one explicit skeptic pass over the whole list.
A finding survives only if it passes EVERY gate below — drop anything that fails
ANY single one (mirrors the post-analysis filter that mature automated reviewers
run to cut low-impact noise):
1. Has a concrete exploit scenario — who, what access, what payload, what result.
2. Confidence is High (or Medium and explicitly on the "needs verification" list).
3. Not a noise-class item lacking proven impact (see above).
4. Not a duplicate root cause of another finding.
Record what you dropped and why in the coverage matrix — silent dropping reads as
"never checked." A short, fully-survivable list beats a padded one.

## Reporting discipline
- One finding per distinct root cause; dedupe cross-domain overlaps.
- Quote the exact vulnerable code/config and cite `file:line`.
- State reachability explicitly (which role/entrypoint).
- Give a concrete fix, not "sanitize input".
- Prefer fewer, verified findings over a long padded list. A client report's
  credibility dies with the first false positive.
