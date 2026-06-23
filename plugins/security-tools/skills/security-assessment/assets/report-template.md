# <Project> — Security Assessment Report

<!--
Fill EVERY placeholder. Delete a row/section only if genuinely not applicable.
The Coverage Matrix and Limitations sections are mandatory — they are what make
this credible as client evidence. Never imply coverage you did not achieve.
-->

| | |
|---|---|
| **Assessment date** | <YYYY-MM-DD> |
| **Target** | <project / repo> |
| **Branch / commit** | `<branch>` @ `<short-sha>` |
| **Assessment type** | Source-code security review (white-box / SAST-style) + infrastructure configuration review + software-composition (dependency) analysis<!-- + dynamic validation if performed --> |
| **Components in scope** | <list apps/services/layers reviewed> |
| **Components out of scope** | <e.g. live DAST, social engineering, third-party services> |
| **Overall risk rating** | <Critical / High / Medium / Low> |

---

## 1. Methodology & Coverage

This assessment was performed by manual, tool-assisted review of source code,
infrastructure-as-code, and dependency manifests. It is a **white-box static
review**<!-- adjust if dynamic validation was done -->, not a full dynamic
penetration test. Findings are derived from reading source and configuration;
exploitability is reasoned from data-flow analysis. Where exploitability depends
on runtime behaviour not dynamically confirmed, this is stated explicitly.

Techniques applied: authorization review (roles × resources), input-handling
review (injection / SSRF / path / upload / deserialization), authentication &
session review, secrets scan (with git-tracking verification), infrastructure
review (TLS / headers / containers / service exposure), and software-composition
analysis.

### Coverage matrix
| Area | Coverage | Method |
|---|---|---|
| Authorization / access-control layer | <e.g. 26/26 tables, all roles> | Manual review |
| API / handlers / routes | <e.g. 34/34 handlers> | Manual review |
| Web client XSS sinks | <n/n> | Manual + dependency cross-check |
| Authentication / session / JWT | <Complete / Partial> | Manual review |
| File upload / storage | <Complete / Partial> | Manual review (validate + serve) |
| Secrets in source | Complete | Repo grep + `git ls-files` |
| Infrastructure / ingress | <Complete / Partial> | Config review |
| Dependencies (SCA) | Production tree | `<pnpm/npm/pip/cargo/go> audit` |
| Dynamic / live exploitation | <Not performed / Performed on staging> | <see §6> |

---

## 2. Executive Summary

<2–4 sentences: the dominant risk theme in plain language, the most important
systemic issue, and the headline business impact. Name the multiplier if one
exists (e.g. unverified token issuance making authz gaps reachable).>

### Findings by severity
| Severity | Count | Domains |
|---|---|---|
| **Critical** | <n> | <domains> |
| **High** | <n> | <domains> |
| **Medium** | <n> | <domains> |
| **Low** | <n> | <domains> |

**Top-priority remediations:**
1. <highest-impact, lowest-effort first>
2. ...

---

## 3. Critical Findings

<!-- Repeat this block per Critical finding. Then a §4 High, §5 Medium/Low with
the same structure (condense Medium/Low to one line each if many). -->

### C-1 — <Title>
- **Location**: `<file:line>` or `<table:role:permission>`
- **Confidence**: <High / Demonstrated>
- **Issue**: <what it is; quote the exact vulnerable code/config>
- **Impact**: <what an attacker-controlled role can do>
- **Reachability**: <which role/entrypoint reaches it; tie to trust model>
- **Exploit scenario**: <attacker with `<role>` sends `<request>` → obtains `<result>`>
- **Evidence**:
  ```
  <vulnerable code/config snippet, or sanitized request/response if validated>
  ```
- **Fix**: <concrete remediation>

---

## 4. High-Severity Findings
<!-- same structure as §3 -->

## 5. Medium & Low Findings
<!-- group; one line each is fine: ID — Title — location — one-line fix -->

---

## 6. Limitations & Verification Notes

This is a **static (white-box) review**<!-- amend if dynamic performed -->. It
did not include <dynamic exploitation against a live environment / the following
areas>. Items requiring runtime confirmation to finalize severity:
- <V-1: what needs live confirmation and how severity could change>

Findings reflect the **declared** state of the code/config at the assessed
commit. Absence of a finding in a covered area means no high-confidence issue was
identified by source review — not a guarantee of absence of all runtime issues.

**Recommended next step for demonstrable evidence:** <e.g. a short dynamic
validation pass on staging to capture request/response evidence for the Critical
access-control findings.>

---

*Prepared via tool-assisted source review on <date> against `<branch>@<sha>`.
Findings reflect the state of the code at that commit.*
