# Framework-specific authorization playbooks

How to read the access-control layer for each common stack, and what a correctly-
scoped vs. broken permission looks like. Jump to the section matching the target.

## Hasura (GraphQL)
**Where**: `*/metadata/databases/*/tables/<table>.yaml`. Each file has
`select_permissions`, `insert_permissions`, `update_permissions`,
`delete_permissions`, each a list of `{role, permission}`.
**Audit every table file × every attacker-controlled role.** Ignore the trusted
admin role's permissions.

Read each permission's `filter` (select/update/delete) and `check` (insert):
- `filter: {}` → **all rows**. On PII/business tables for anonymous/user = Critical.
- `filter: { user_id: { _eq: "X-Hasura-User-Id" } }` → scoped to self = OK.
- `check: {}` on insert → caller can insert anything, including forged FKs.
- Insert/update `columns:` listing `user_id`, `role`, `status`, price/score
  fields → mass-assignment; confirm a `set:` clause clamps the sensitive ones.
- Any `delete_permissions` for anonymous/user is almost always wrong.
- `allow_aggregations: true` on a sensitive table leaks counts/sums.
- Actions: check `metadata/actions.yaml` `permissions:` (role allow-list) AND the
  handler's in-code ownership check — an action with `role: user` and no handler
  check is an IDOR.
Also check: `graphql_schema_introspection.yaml` (introspection disabled for
public roles?), `api_limits.yaml` (depth/rate limits set?).

## Supabase / PostgREST (Postgres RLS)
**Where**: SQL migrations with `CREATE POLICY ... ON <table>`, and
`ALTER TABLE ... ENABLE ROW LEVEL SECURITY`.
- A table with RLS **not enabled** but exposed via the API → fully open. Critical.
- `USING (true)` / `WITH CHECK (true)` for the `anon` or `authenticated` role on
  sensitive data → unrestricted. Scoped looks like `USING (auth.uid() = user_id)`.
- `anon` role with insert/update/delete policies → unauthenticated writes.
- Check the `service_role` key is never shipped to the client (it bypasses RLS).
- Storage buckets: `public` buckets + permissive storage policies = open files.

## Express / Fastify / NestJS / Hono (REST)
**Where**: route definitions + middleware/guards.
- Map every route to its auth middleware. A route with no `requireAuth`/
  `@UseGuards(AuthGuard)` that touches data = missing function-level authz.
- Guard present but no **ownership** check inside the handler → IDOR.
- Global middleware that's bypassable (order matters; routes registered before
  the auth middleware are unprotected).
- Mass assignment: `Model.update(req.body)` / `{ ...req.body }` persisting
  client-controlled `role`/`isAdmin`.

## Next.js (App Router / Server Actions / route handlers)
- `app/**/route.ts` handlers (every method) **and** Pages-Router `pages/api/**`
  routes are public endpoints — each must re-check auth server-side. UI gating is
  not authz.
- **Server Actions** (`'use server'`) are POST endpoints invokable with a forged
  request, not just internal calls — they need the same session + ownership check
  as an API route. A common miss.
- `getServerSession`/`auth()` present? Does it verify the session owns the resource
  it mutates? Use a verified server session, never a client-readable cookie/header.
- `middleware.ts` matcher gaps (a path not covered by the matcher is unprotected).

## Django / DRF
- `permission_classes` on each view; `IsAuthenticated` alone ≠ object-level — look
  for `get_queryset` scoping by `request.user` or `IsOwner`-style permissions.
- `.objects.all()` in a detail view without user filtering → IDOR.
- DRF serializers: `fields = '__all__'` can expose/accept sensitive fields (mass
  assignment) — check `read_only_fields`.

## Rails
- `before_action :authenticate_user!` coverage; Pundit/CanCan policies present
  and actually invoked (`authorize @record`).
- `Model.find(params[:id])` without scoping to `current_user` → IDOR. Scoped:
  `current_user.records.find(params[:id])`.
- Strong params: `permit(...)` must exclude `role`/`admin` etc.

## Spring (Java)
- `@PreAuthorize`/`@Secured` on controllers/services; method-level vs URL-level.
- Object-level: does the service check the principal owns the entity?
- `SecurityFilterChain` `permitAll()` patterns that are too broad.

## General red flags across all stacks
- Authorization decided from a client-supplied value (header, body field, JWT
  claim the client can set).
- "Security through obscurity": relying on UUIDs / hidden URLs instead of checks.
- Inconsistent enforcement: most endpoints check, a few don't — the few are the
  finding.
