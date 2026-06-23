# Domain: Authorization / Access Control / IDOR

The highest-value domain. Most real breaches are broken access control, not
exotic memory bugs. Use the trust-boundary model from recon. For framework-
specific permission systems, ALSO read `framework-authz.md`.

## Core questions
For every sensitive asset × every attacker-controlled role:
1. **Can they READ rows they don't own?** (horizontal IDOR / broken object-level authz)
2. **Can they WRITE/DELETE rows they shouldn't?** (including others' rows, or admin-only tables)
3. **Can they escalate to a higher role or set privileged fields?** (vertical / mass-assignment)
4. **Is the check present at all on every entrypoint?** (missing function-level authz)

## Patterns to hunt

### Object-level (IDOR / BOLA)
- Handler/resolver takes an id (`receiptId`, `orderId`, `userId`) from input and
  acts on it **without confirming it belongs to the caller**. The id being a UUID
  is NOT protection.
- Query filters by the requested id but not by `currentUser` → any id works.
- Direct object reference in URL/path returning another user's data.
- **Verify**: does the code compare resource.owner to the session identity, or
  scope the query with `where owner = currentUser`? If neither → IDOR.

### Function-level (missing/inconsistent authz)
- Privileged endpoint (delete, publish, payout, export) with no role check.
- Authz on the UI (hidden button) but not the API.
- One endpoint in a group checks auth, a sibling forgot to.
- Admin handlers that trust input ids: safe ONLY if the role is truly trusted
  (re-check how that role is obtained — see recon §2). Note the fragility: if
  someone later grants a lower role access, it becomes an instant IDOR.

### Data-layer permissions (Hasura/RLS/PostgREST)
- A `filter: {}` / `USING (true)` / no-WHERE policy on a table with PII or
  business data, granted to anonymous/user → mass read. **Critical.**
- Any insert/update/delete granted to an attacker-controlled role on tables it
  shouldn't write (campaigns, prices, other users' rows) → unauthorized write.
- Insert column lists that include `user_id`/`owner_id`/`role`/`is_admin`/
  `verified`/price/status fields the caller can forge → mass-assignment.
- Aggregation/count permissions that leak totals.
- See `framework-authz.md` for exact metadata shapes and what "scoped correctly"
  looks like per stack.

### Privilege escalation / mass assignment
- Update endpoints that accept a full object and persist `role`, `isAdmin`,
  `accountId`, `price`, `status` from the request body.
- Insert that lets the caller set the owning user to someone else.
- JWT/session where role or user-id comes from a client-supplied field.

### Indirect / business-object access
- Tenant isolation: in multi-tenant apps, is every query scoped by tenant? A
  missing tenant filter = cross-tenant read.
- Workflow state: can a user act on a resource in a state they shouldn't (e.g.
  approve their own request)?

## How to be thorough
- For permission metadata (Hasura/RLS): enumerate **every** table/policy ×
  every attacker-controlled role. Completeness is the deliverable — produce a
  table-by-table coverage list, marking each clean or a finding.
- For code: list every entrypoint reachable by an attacker-controlled role and
  trace each to its data access; confirm an ownership/role check exists.
- Distinguish "scoped to self" (OK) from "filter: {} / true" (finding) precisely
  — quote the exact filter.

## Reporting
Cite `table:role:permission` or `file:line`. State which attacker-controlled
role reaches it and exactly what data/operation is exposed. Broad read of PII or
any destructive write by anonymous/unverified-user is Critical.
