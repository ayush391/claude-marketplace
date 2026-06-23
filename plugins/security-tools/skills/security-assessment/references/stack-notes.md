# Stack notes: TS / React / Vite / Next.js / Node / Lambda

Cross-cutting, framework-specific footguns. The skill is stack-agnostic; this file
captures the patterns most common in JS/TS shops so audits of these projects don't
miss the idiomatic bugs. Read alongside the domain references — these say *where*
in this stack each class tends to live.

## The server/client boundary (secret leakage)
- **`NEXT_PUBLIC_*` and `VITE_*` env vars are compiled into the browser bundle.**
  Any such var that holds a real secret (service key, signing secret, private API
  token) is publicly disclosed. Flag by name (`*_SECRET`, `*_KEY`, `*_TOKEN`) and
  confirm it's a true secret, not a publishable/anon key (Stripe `pk_`, Supabase
  anon key, and analytics IDs are designed to be public — not findings).
- A secret imported into a **client component** (`'use client'`) or any module that
  a client component imports → bundled. Server-only secrets must stay in server
  components, route handlers, server actions, or API routes.
- `import.meta.env` (Vite) only exposes `VITE_`-prefixed vars to the client — same
  rule. Non-prefixed vars stay server-side; don't flag those as exposed.

## Next.js authz (the entrypoint reminder)
The full per-entrypoint authz checklist (App Router route handlers, Pages-Router
`pages/api/**`, Server Actions, `middleware.ts` matcher gaps) lives in
`framework-authz.md` → Next.js. The load-bearing JS/TS reminder: **Server Actions
and route handlers are public HTTP/POST endpoints**, invokable with a forged
request — middleware and UI gating are not a substitute for a per-entrypoint
session + ownership check. Don't re-report the same gap from both files.

## Node / Express / Hono
- Auth as middleware: confirm it's applied to the router/route, not just defined.
  An `requireAuth` that exists but isn't mounted on a route is not protection.
- Mass assignment: `Model.update(req.body)` / spreading `...req.body` into a DB
  write lets a caller set fields they shouldn't (role, ownerId, isAdmin). Flag
  unbounded body→DB writes; expect an explicit allowlist / Zod-picked shape.
- Trust boundary on reverse-proxy headers (`x-forwarded-for`, custom `x-user-id`):
  never trust client-settable headers for identity.

## Lambda / serverless
- **Event-source trust is the core authz question.** A handler's `event` shape and
  trust depend on how it's invoked: API Gateway/HTTP API **with an authorizer**
  (authenticated) vs. a **Function URL with `authType: NONE`** or a route with no
  authorizer (fully anonymous) vs. async sources (S3/SQS/EventBridge — not directly
  user-callable). Map each handler in `serverless.yml`/`template.yaml` to its trigger
  and authorizer before trusting `event` identity claims.
- Don't re-trust an authorizer's claims for *row-level* access — authn ≠ authz; the
  handler still must check the caller owns the resource (IDOR still applies).
- Secrets: env vars on a function are readable by anyone with `lambda:GetFunction`;
  prefer Secrets Manager/SSM for high-value secrets. Flag long-lived secrets baked
  into `serverless.yml`/`template.yaml` env blocks committed to the repo.
- IAM: over-broad function roles (`Action: '*'`, `Resource: '*'`, `dynamodb:*` on
  all tables) widen blast radius — note as infra finding.

## React / Vite client
- `dangerouslySetInnerHTML` with non-constant input → XSS (see `domain-web-client.md`).
- Auth/role gating done **only** in the client (hiding a button, a client-side route
  guard) is not access control — the API must enforce it. Client-only gating is a
  finding only if the underlying endpoint is also unprotected; verify the endpoint.
- Vite dev-server config (`server.proxy`, `server.host: true`, exposed `0.0.0.0`)
  matters only for dev; don't report dev-only settings as production findings.

## TypeScript caveat
- Types are erased at runtime — a typed handler param does NOT validate input.
  External input still needs runtime validation (Zod/valibot/manual). "It's typed
  as `string`" is not a defense against injection.
