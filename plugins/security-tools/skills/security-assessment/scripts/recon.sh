#!/usr/bin/env bash
# recon.sh — deterministic first-pass reconnaissance for a security assessment.
# Read-only. Prints a structured report to stdout. Never mutates the repo.
#
# Usage: recon.sh [TARGET_DIR]   (defaults to current directory)
#
# Emits sections the orchestrator uses to scope the audit:
#   stack, entrypoints, authorization layer, secrets surface, dependency audit.
# Heavy lifting (reasoning about findings) is left to the model; this just
# gathers ground-truth facts fast and consistently.

set -uo pipefail
ROOT="${1:-.}"
cd "$ROOT" 2>/dev/null || { echo "recon: cannot cd to $ROOT"; exit 1; }

# Limit walking into junk. Used by grep/find via prune.
PRUNE='-name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name .nx -o -name .webpack -o -name .serverless -o -name .local -o -name coverage -o -name vendor -o -name target -o -name __pycache__ -o -name .venv'
section() { printf '\n===== %s =====\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

section "REPO"
echo "path: $(pwd)"
if have git && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "branch: $(git rev-parse --abbrev-ref HEAD 2>/dev/null)"
  echo "head: $(git log -1 --oneline 2>/dev/null)"
fi

section "STACK MARKERS"
# Manifests / lockfiles / framework signatures reveal the stack.
for f in package.json pnpm-lock.yaml yarn.lock requirements.txt pyproject.toml \
         go.mod Cargo.toml composer.json Gemfile pom.xml build.gradle tsconfig.json \
         next.config.js next.config.mjs next.config.ts nuxt.config.ts \
         vite.config.js vite.config.ts vite.config.mjs vite.config.mts \
         docker-compose.yml docker-compose.yaml Dockerfile vercel.json serverless.yml \
         template.yaml sam.yaml schema.prisma supabase/config.toml; do
  found=$(find . \( $PRUNE \) -prune -o -name "$(basename "$f")" -print 2>/dev/null | head -5)
  [ -n "$found" ] && echo "$found"
done

section "AUTHORIZATION LAYER (where access control lives)"
# The single most-missed surface. Surface every likely authz mechanism so the
# orchestrator never skips it.
echo "-- Hasura metadata (per-table/role permissions):"
find . \( $PRUNE \) -prune -o -type d -name metadata -path '*hasura*' -print 2>/dev/null | head
find . \( $PRUNE \) -prune -o -type d -name tables -path '*hasura*' -print 2>/dev/null | head
echo "-- Postgres RLS / policies (SQL):"
grep -rliE 'row level security|create policy|enable row level' --include='*.sql' . 2>/dev/null | grep -vE 'node_modules|/dist/|.webpack|.serverless|/.local/|/.next/' | head
echo "-- Supabase:"
find . \( $PRUNE \) -prune -o -type d -name supabase -print 2>/dev/null | head
echo "-- GraphQL schema/resolvers:"
find . \( $PRUNE \) -prune -o -type f \( -name '*.graphql' -o -name 'schema.gql' \) -print 2>/dev/null | head
echo "-- Auth middleware / guards / decorators:"
grep -rliE 'requireAuth|isAuthenticated|@UseGuards|AuthGuard|ensureLoggedIn|permission_classes|before_action|authorize|@PreAuthorize|withAuth|getServerSession|middleware' \
  --include='*.ts' --include='*.tsx' --include='*.js' --include='*.py' --include='*.rb' --include='*.go' --include='*.java' . 2>/dev/null \
  | grep -vE 'node_modules|/dist/|\.spec\.|\.test\.' | head -25

section "ENTRYPOINTS (attacker-reachable surface)"
echo "-- HTTP routes / handlers / actions:"
find . \( $PRUNE \) -prune -o -type f \( -name 'route.ts' -o -name 'route.js' -o -name '*.controller.ts' \) -print 2>/dev/null | head -40
grep -rlnE '@(Get|Post|Put|Patch|Delete)\(|app\.(get|post|put|patch|delete)\(|router\.(get|post|put|patch|delete)\(|@app\.route|@router\.(get|post)' \
  --include='*.ts' --include='*.js' --include='*.py' . 2>/dev/null | grep -vE 'node_modules|/dist/|.webpack|.serverless|/.local/|/.next/' | head -30
echo "-- Next.js Pages-Router API routes (pages/api):"
find . \( $PRUNE \) -prune -o -type f -path '*pages/api/*' \( -name '*.ts' -o -name '*.js' \) -print 2>/dev/null | head -30
echo "-- Next.js Server Actions ('use server' — POST endpoints, each needs its own authz):"
grep -rlnE "^['\"]use server['\"]" --include='*.ts' --include='*.tsx' . 2>/dev/null | grep -vE 'node_modules|/dist/|/.next/' | head -20
echo "-- Lambda / serverless handlers:"
find . \( $PRUNE \) -prune -o -type d \( -name handlers -o -name functions \) -print 2>/dev/null | head
echo "-- Serverless/SAM function + authorizer config (handlers reachable WITHOUT an authorizer are anon entrypoints):"
grep -rniE 'authorizer|functionUrl|httpApi|http:|events:|handler:' --include='serverless.yml' --include='serverless.yaml' --include='template.yaml' --include='samconfig.toml' . 2>/dev/null | head -25

section "DANGEROUS SINKS (grep — investigate before flagging)"
grep -rnE 'dangerouslySetInnerHTML|v-html|innerHTML *=|\beval\(|new Function\(|child_process|execSync|\bexec\(|os\.system|subprocess.*shell=True|pickle\.loads|yaml\.load\(|mark_safe|\.raw\(|RawSQL|createRawSQL' \
  --include='*.ts' --include='*.tsx' --include='*.js' --include='*.py' --include='*.rb' --include='*.go' . 2>/dev/null \
  | grep -vE 'node_modules|/dist/|\.spec\.|\.test\.|\.map' | head -40

section "SECRETS SURFACE"
echo "-- env files TRACKED in git (only these can leak via repo):"
if have git && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git ls-files 2>/dev/null | grep -iE '(^|/)\.env|secret|credential' | grep -vE '\.example$|\.sample$|\.gpg$|\.enc$' | head -20
fi
echo "-- client-BUNDLED env vars (NEXT_PUBLIC_/VITE_/import.meta.env ship to the browser — flag any that name a secret/key/token):"
grep -rnE 'NEXT_PUBLIC_[A-Z0-9_]*(SECRET|KEY|TOKEN|PASSWORD|PRIVATE)|VITE_[A-Z0-9_]*(SECRET|KEY|TOKEN|PASSWORD|PRIVATE)|import\.meta\.env\.[A-Z0-9_]*(SECRET|KEY|TOKEN|PASSWORD)' \
  --include='*.ts' --include='*.tsx' --include='*.js' --include='*.jsx' --include='*.env*' . 2>/dev/null \
  | grep -vE 'node_modules|/dist/|\.spec\.|\.test\.' | head -20
echo "-- hardcoded secret patterns in source (verify each — many are false positives):"
grep -rnE 'AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY|(password|passwd|secret|api_?key|token)[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"' ]{8,}' \
  --include='*.ts' --include='*.js' --include='*.py' --include='*.go' --include='*.rb' --include='*.yml' --include='*.yaml' --include='*.env*' . 2>/dev/null \
  | grep -vE 'node_modules|/dist/|process\.env|os\.environ|getenv|example|sample|placeholder|<your|changeme|xxxx|\.spec\.|\.test\.' | head -25

section "DEPENDENCY AUDIT (SCA)"
# Prefer osv-scanner: cross-ecosystem (npm/pip/cargo/go/maven/…), OSV.dev data,
# low false-positives, and it also flags known-malicious/typosquat packages.
# Scanner overlap between tools is only ~60%, so ALSO run the native per-ecosystem
# audit as a second source. osv-scanner exits non-zero when vulns ARE found —
# fine, there's no `set -e`; we just capture its output. It honours .gitignore,
# so node_modules etc. are skipped. For triaging what it reports (CVSS vs EPSS vs
# CISA KEV / actively-exploited), see references/cve-lookup.md.
if have osv-scanner; then
  echo "-- osv-scanner (OSV.dev, all ecosystems) — PRIMARY"
  timeout 240 osv-scanner scan -r . 2>&1 | tail -40
else
  echo "-- osv-scanner NOT installed — recommended primary SCA:"
  echo "   https://github.com/google/osv-scanner (install: 'go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest' or brew). Falling back to native audits only."
fi
echo "-- native ecosystem audit(s) (second source):"
if [ -f package.json ]; then
  if have pnpm && [ -f pnpm-lock.yaml ]; then echo "-- pnpm audit --prod"; timeout 180 pnpm audit --prod 2>&1 | tail -8
  elif have npm; then echo "-- npm audit --omit=dev"; timeout 180 npm audit --omit=dev 2>&1 | tail -8; fi
fi
[ -f requirements.txt ] && have pip-audit && { echo "-- pip-audit"; timeout 180 pip-audit 2>&1 | tail -15; }
[ -f Cargo.toml ] && have cargo-audit && { echo "-- cargo audit"; timeout 180 cargo audit 2>&1 | tail -15; }
[ -f go.mod ] && have govulncheck && { echo "-- govulncheck"; timeout 180 govulncheck ./... 2>&1 | tail -15; }

section "SECURITY HEADERS / INGRESS CONFIG"
find . \( $PRUNE \) -prune -o -type f \( -iname 'Caddyfile' -o -name 'nginx.conf' -o -name '*.nginx' -o -name 'middleware.ts' -o -name 'next.config.*' \) -print 2>/dev/null | head
grep -rliE 'Strict-Transport-Security|Content-Security-Policy|X-Frame-Options|X-Content-Type-Options' \
  --include='*.conf' --include='Caddyfile' --include='*.ts' --include='*.js' . 2>/dev/null | grep -vE 'node_modules|/dist/|.webpack|.serverless|/.local/|/.next/' | head

echo
echo "===== RECON COMPLETE — feed sections into the domain audits. ====="
