---
name: security-assessment
description: >-
  End-to-end security/vulnerability assessment of an entire project (any stack),
  producing a client-ready evidence report. Use when the user asks to "run a
  security test/scan/assessment", "pentest this project", "find all
  vulnerabilities", "audit security across the whole app", "produce a security
  report for a client", or wants comprehensive coverage of OWASP-style issues
  PLUS project-specific access-control logic. Goes beyond single-file code
  review: maps the trust boundaries and authorization layer first, audits every
  domain (authz/IDOR, injection, auth/session, uploads/SSRF, web/XSS/CSRF,
  infra/secrets, dependencies), verifies findings, and writes a structured
  assessment report with a coverage matrix. Static-first; optional opt-in
  dynamic validation against a running instance.
---

# Security Assessment

Run a comprehensive, repeatable security assessment of a whole project and emit
a client-ready evidence report. This orchestrates breadth (every common
vulnerability class) **and** depth (project-specific access-control logic that
generic scanners miss).

## The one rule that makes this skill worth running

**The biggest miss in code-only reviews is the authorization layer.** Pattern-
grepping for XSS/SQLi finds textbook bugs but walks straight past the place
where real breaches live: who is allowed to read/write which row. Before any
domain audit, you MUST locate where access control is enforced (DB row-level
permissions, GraphQL/Hasura role permissions, route middleware, policy files)
and identify which roles are **attacker-controlled**. If you skip this, the
report is worthless no matter how many low-severity header findings it lists.

## Workflow (follow in order)

Create a TodoWrite list from these phases so progress is visible.

### Phase 0 — Scope & rules of engagement
Confirm with the user (once, briefly) if not already clear:
- **Target**: which repo/dir/branch. Default to the current repo at HEAD.
- **Mode**: static-only (default) vs. static + opt-in dynamic validation. Only
  do dynamic testing with explicit authorization AND a target environment
  (never production unless the user insists and owns it). See
  `references/dynamic-validation.md`.
- **Output**: report path (default `docs/security/<YYYY-MM-DD>-<project>-security-assessment.md`).

### Phase 1 — Recon (deterministic)
Run the bundled script to gather ground truth fast:
```bash
bash <skill_dir>/scripts/recon.sh <target_dir>
```
It prints: stack markers, the **authorization layer**, entrypoints, dangerous
sinks, secrets surface, dependency-audit output, and ingress/header config.
Read every section. If the "AUTHORIZATION LAYER" section is empty, do not assume
there is none — investigate manually (see `references/recon.md`).

For the dependency (SCA) results, `osv-scanner` is the preferred scanner (the
script uses it when installed, with native `audit` as a second source). To turn
the raw advisory list into real findings — reachability, CVSS vs EPSS vs CISA-KEV
"actively exploited", and fixed versions — use `references/cve-lookup.md`.

Then read `references/recon.md` to build the **trust-boundary model**: list the
roles, mark which are attacker-controlled (anonymous, self-signup, any token
issued without verification), and list the sensitive assets (PII, payments,
credentials, files). This model drives everything downstream.

### Phase 2 — Plan the domain audits
Based on what recon found, select which domains apply. Default to ALL of them
for a full assessment. Each maps to a reference checklist:

If the stack is JS/TS (React, Vite, Next.js, Node, Lambda — the common case),
also read `references/stack-notes.md` and give it to every domain agent: it maps
the framework-specific footguns (the `NEXT_PUBLIC_`/`VITE_` client-secret boundary,
per-entrypoint authz for Server Actions + API routes, Lambda event-source trust,
mass assignment, client-only gating) onto the domains below.

| Domain | Reference | Core question |
|---|---|---|
| Authorization / IDOR / access control | `references/domain-authorization.md` + `references/framework-authz.md` | Can an attacker-controlled role read/write data it shouldn't? |
| Injection | `references/domain-injection-input.md` | Does untrusted input reach a query/command/template interpreter? |
| Auth & session | `references/domain-auth-session.md` | Is identity established and protected correctly (tokens, JWT, cookies, password)? |
| Uploads / SSRF / path / deserialization | `references/domain-injection-input.md` | Can input control a file path, outbound request, or object graph? |
| Web client (XSS/CSRF/headers/CORS) | `references/domain-web-client.md` | Can an attacker run script or forge requests in a victim's session? |
| Infra / secrets / config | `references/domain-infra-secrets.md` | Are services, TLS, containers, and secrets configured safely? |
| Business logic / race / workflow | `references/domain-business-logic.md` | Can legitimate functionality be manipulated (double-spend, workflow skip, buy-for-$0)? |
| Dependencies (SCA) | `references/cve-lookup.md` (scan run in recon) | Any known-vulnerable packages reachable in prod? |

### Phase 3 — Run the audits (parallelize)
For a non-trivial project, dispatch the domain audits as **parallel subagents**
(Agent tool, `general-purpose` or `Explore`), one per domain, in a single
message. Give each agent: the trust-boundary model, the relevant reference file
path to read, and an instruction to return findings in the standard finding
format (below) PLUS an explicit coverage list (files/tables/routes examined).
For a small project, do the passes inline instead.

The authorization audit is the highest-value one — for permission-heavy stacks
(Hasura, RLS/Supabase, GraphQL), tell that agent to enumerate **every** table/
role/policy, not a sample. Coverage completeness is part of the evidence.

### Phase 4 — Consolidate, dedupe, assign severity
Merge agent outputs. Deduplicate findings that surfaced in multiple domains
(e.g. an upload bug that is also a stored-XSS). Apply the confidence and
severity rubric in `references/methodology.md`. Drop LOW-confidence/theoretical
items or move them to a "Needs verification" list — do not pad the report.

### Phase 5 — Verify flagship findings (do not skip)
For every Critical/High finding you intend to report, **open the cited file/
line yourself and confirm it** (a subagent's claim is not evidence). This is
non-negotiable for a client deliverable — you are putting your name on it. If a
claim does not hold up, downgrade or drop it.

### Phase 6 — (Optional) Dynamic validation
Only if the user enabled it in Phase 0. Follow `references/dynamic-validation.md`
to safely convert high-confidence static findings into demonstrated ones with
captured request/response evidence.

### Phase 7 — Write the report
Use `assets/report-template.md` as the skeleton. Fill every section. The
**coverage matrix** and the **limitations** section are mandatory — they are
what make the document credible as client evidence (state honestly that it is a
white-box review and what was/was not dynamically tested). Never imply coverage
you did not achieve; absence of a finding in an unreviewed area is not "clean".

Save to the agreed path. Offer next steps: convert to .docx/PDF, draft
remediation PRs, or run the dynamic validation pass.

## Standard finding format
Every finding (from agents and in the report) uses:
- **ID / Title / Severity** (Critical/High/Medium/Low) and **Confidence** (High/Medium)
- **Location**: `file:line` (or `table:role:permission` for authz metadata)
- **Issue**: the vulnerable pattern, with the exact code/config quoted
- **Impact**: what an attacker-controlled role can actually do
- **Reachability**: which role/entrypoint reaches it (tie back to the trust model)
- **Exploit scenario**: a concrete who/what/how — "an attacker with `<role>` sends
  `<request>` and obtains `<result>`". If you can't write this, it isn't a finding.
- **Fix**: concrete remediation

## Hard rules
- **Report HIGH-confidence, exploitable findings.** Investigate data flow before
  flagging; server-controlled config is not attacker input. Full rubric and the
  "do not flag" list are in `references/methodology.md` — read it first.
- **Verify before reporting.** Especially Critical/High (Phase 5).
- **Be honest about scope.** Static ≠ dynamic. Say so.
- **Authorization first.** If you produced a report without auditing the access-
  control layer, you did it wrong.
