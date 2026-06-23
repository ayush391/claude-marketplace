# Recon: build the trust-boundary model

Goal of this phase: turn the raw `recon.sh` output into a one-page mental model
that drives every downstream audit. Spend real effort here — a wrong trust model
makes the whole assessment wrong.

## 1. Identify the stack
From STACK MARKERS, name the frontend, backend, API style, datastore, auth
provider, and hosting. This selects which framework playbook to use (see
`framework-authz.md`) and which dependency scanner already ran.

## 2. Enumerate roles and mark attacker-controlled ones
List every role/principal the system recognizes. For each, answer: **how does
someone obtain this role?**
- **Anonymous / public** → always attacker-controlled.
- **Self-service signup** → attacker-controlled.
- **Token issued without identity verification** (e.g. "submit an email, get a
  JWT", magic-link without click, API key printed in client) → attacker-
  controlled. This is the trap: such roles look "authenticated" but anyone can
  mint one. Trace the token-issuing endpoint to confirm.
- **Invite-only / admin-provisioned / SSO-verified** → trusted (but verify the
  provisioning path can't be self-triggered).

Write the result as a table: `role → how obtained → trusted? (Y/N)`.

## 3. Locate the authorization enforcement layer(s)
There is almost always one canonical place where "can this principal do this?"
is decided. Find it. Common locations by stack:
- **Hasura**: `*/metadata/databases/*/tables/*.yaml` — per-table, per-role
  `select/insert/update/delete_permissions`. THE authz boundary. Audit every file.
- **PostgREST / Supabase**: Postgres Row-Level Security policies (`CREATE POLICY`).
- **GraphQL (Apollo/Nest/etc.)**: resolver-level guards / directives / shield rules.
- **REST (Express/Fastify/Nest)**: route middleware, `@UseGuards`, per-route auth.
- **Django/DRF**: `permission_classes`, queryset filtering by `request.user`.
- **Rails**: `before_action`, Pundit/CanCan policies, scoped queries.
- **Spring**: `@PreAuthorize`, `SecurityFilterChain`.
- **Serverless/Lambda behind an API gateway or Hasura action**: the action's
  role allow-list PLUS in-handler ownership checks. Both matter.

If recon found none, the app may rely entirely on in-code checks (or have none —
which is itself the finding). Grep the entrypoints for any authorization call.

## 4. Map sensitive assets
List what must be protected: PII (emails, names, phone, addresses), credentials/
password hashes, payment/financial data, uploaded files, internal business data,
admin-only operations (publish, delete, payout). Each asset × each attacker-
controlled role = a question the authz audit must answer.

## 5. Note the entrypoints
From ENTRYPOINTS: every route/handler/action is an attack surface. For each,
note which role can call it and what it touches. Flag any state-changing or
data-reading entrypoint callable by an attacker-controlled role for deep review.

## Output of this phase
A short written model:
- Stack summary (one line)
- Roles table (role / how obtained / trusted)
- Authz layer location(s)
- Sensitive assets list
- Attacker-reachable entrypoints

Hand this model to every domain audit agent verbatim — it is their shared
context and the thing that lets them reason about real reachability.
