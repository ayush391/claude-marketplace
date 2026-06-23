# Domain: Infrastructure, Secrets & Configuration

Deployment-layer issues: exposed services, weak transport, container hygiene,
and committed secrets. Source: `recon.sh` SECRETS / HEADERS sections + manual
review of compose files, Dockerfiles, ingress config, and env files.

## Secrets
- **Committed secrets are Critical** — but verify they're actually tracked and
  real, not placeholders. Run `git ls-files | grep -iE '\.env|secret'`; an
  untracked local `.env` is NOT a finding. Encrypted (`.gpg`/`.enc`/sops) tracked
  files are fine.
- Hardcoded patterns in source: `AKIA…` (AWS), `-----BEGIN … PRIVATE KEY`,
  inline `password=`/`api_key=`/admin secrets, Slack/Stripe/GitHub tokens.
  Exclude `process.env`/`os.environ`/`getenv` reads and example/placeholder values.
- Secrets passed as Docker build args (baked into image layers) or printed to
  logs.
- Weak/default credentials: `postgres/postgres`, `admin/admin`, default MinIO/
  Hasura admin secret, short/guessable values.

## Transport / ingress exposure
- Services published directly to the host (`ports: ["8080:8080"]`) bypassing the
  TLS-terminating reverse proxy → plaintext + admin surfaces exposed. Bind to
  `127.0.0.1` or route only through the proxy.
- Admin consoles exposed publicly (DB admin, MinIO console `:9001`, Hasura
  console, Redis, Elasticsearch) — especially over plaintext.
- Reverse proxy serving sensitive endpoints over HTTP (no auto-TLS on bare-port
  blocks).
- Database/cache bound to `0.0.0.0` and reachable from outside the host network.

## Platform / framework prod hardening
- Hasura: `HASURA_GRAPHQL_ENABLE_CONSOLE=true` or `DEV_MODE=true` on a public
  env (leaks errors + admin surface); introspection enabled for public roles;
  no API depth/rate limits; CORS unset (`*`).
- Debug mode on in prod (Django `DEBUG=True`, Flask debug, Rails dev) → stack
  traces / RCE via debugger.
- `INSECURE_SKIP_TLS_VERIFY`/`rejectUnauthorized:false` for outbound calls → MITM.
- Verbose error responses returning stack traces / SQL to clients.

## Containers
- No `USER` directive → runs as root. Unpinned base images (`:latest`).
- Entrypoint overridden by compose `command:` so an init/hardening script never
  runs — verify the *effective* runtime config, not just the script's intent.
- Excessive capabilities / `privileged: true` / docker socket mounted.

## Object storage / cloud
- Public-read buckets serving user uploads inline (ties to stored-XSS, see
  uploads). Overly broad bucket/IAM policies. Presigned URLs without content-type
  / expiry constraints.

## CI/CD & supply chain (if in scope)
- Secrets in CI config; unpinned third-party actions; `pull_request_target` with
  checkout of untrusted code; artifacts published without provenance.

## Reporting
Committed real secret = Critical. Public admin surface / plaintext admin secret =
High. Dev-mode/console on public env = High. Missing headers, root containers,
unpinned images, TLS-skip in non-prod = Low/Medium. Always provide the concrete
config line and the safe value.
