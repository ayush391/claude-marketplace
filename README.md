# ayush-claude-marketplace

A personal [Claude Code](https://claude.com/claude-code) plugin marketplace.

## Install

```
/plugin marketplace add ayush391/claude-marketplace
/plugin install security-tools@ayush-claude-marketplace
```

## Plugins

### `security-tools`

Provides the **`security-assessment`** skill: an end-to-end security/vulnerability
assessment of an entire project (any stack), producing a client-ready evidence
report. It maps trust boundaries and the authorization layer first, then audits
every domain (authz/IDOR, injection, auth/session, uploads/SSRF, web/XSS/CSRF,
infra/secrets, dependencies), verifies findings, and writes a structured report
with a coverage matrix. Static-first, with optional opt-in dynamic validation
against a running instance.

Invoke it by asking Claude to "run a security assessment / pentest this project /
find all vulnerabilities", or however the skill's triggers are described.
