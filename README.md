# secret-hub-private

Centralized Security Gate (reusable GitHub Actions workflow) for private repositories owned by `raas95`:

- **Secret Scan**: TruffleHog (`verified` by default, configurable via `trufflehog_results` input)
- **Code Scan 1 (Semgrep)**: AST/pattern-based SAST (`p/default p/security-audit p/owasp-top-ten` + built-in custom rules without copying `.semgrep.yml` into caller repos), scoped to **Node.js/JavaScript/TypeScript, React (`.jsx`/`.tsx`), Vue (`.vue`) and HTML files**. Semgrep removed its Vue parser in 1.93.0, so `<script>` / `<script setup>` blocks in `.vue` and inline `<script>` blocks in HTML are extracted (same line numbers, `lang="ts"` kept as TypeScript) and scanned with the JavaScript/TypeScript rules; `v-html` in Vue templates is checked by a generic-mode rule. A built-in rule also flags deserializers that can execute code (CWE-502) as `ERROR`
- **Code Scan 2 (Joern)**: Code Property Graph (CPG) SAST, scoped to **Node.js/Express, browser JavaScript/TypeScript (DOM), React, Vue (`.vue`, parsed natively by Joern) and inline `<script>` in HTML files**. Interprocedural taint-flow analysis (`ossdataflow` `reachableByFlows`) from Express `req.*` to SQLi, Command Injection, Code Injection, Path Traversal, SSRF and Insecure Deserialization (`node-serialize`, `serialize-to-js`, `funcster`, `cryo`) sinks, and from DOM / router sources (`location.*`, `document.URL`, `document.referrer`, `window.name`, Vue Router `$route.query`/`params` and `useRoute()`, React Router `useParams()`/`useSearchParams()`) to DOM XSS sinks (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`). Each rule's score is its **CVSS v4.0** base score (vector documented next to the rule, reasonable worst case for a public unauthenticated endpoint), and severity follows the CVSS v4.0 scale (9.0+ Critical, 7.0+ High, 4.0+ Medium).
- **Dependency & Secret Scan**: Trivy (`HIGH,CRITICAL`, builds an ephemeral lockfile when only `package.json` exists, queries package registries, and verifies candidate upgrades against Trivy DB to recommend the latest CVE-free version). Vulnerability findings are scoped to **Node.js packages** (npm/yarn/pnpm/bun lockfiles) plus **JS libraries loaded from CDNs in HTML** (`<script src>` from jsDelivr, unpkg, cdnjs, Google Hosted Libraries and code.jquery.com with an exact `x.y.z` version), reported against the HTML file and line. Secret scanning still covers all files.
- **Coverage list** (CWE Top 25 mapping, rules, CVSS v4.0 scores, how to ignore findings): [docs/security-coverage.md](docs/security-coverage.md)
- **Reporting**: GitHub Actions Job Summary, automated PR comments, and optional Telegram notifications (`TELEGRAM_TOKEN` & `TELEGRAM_CHAT_ID`)

## Required One-Time GitHub Settings

Because `secret-hub-private` is **Private**, enable workflow sharing so other private repositories (such as `sass-tes`) can invoke it:

1. Open **Settings** in `raas95/secret-hub-private`.
2. Navigate to **Actions** -> **General**.
3. Scroll down to **Access**, select **Accessible from repositories owned by the 'raas95' user**, and click **Save**.

## Caller Workflow Example (e.g. `sass-tes`)

Save as `.github/workflows/security.yml`:

```yaml
name: Security Gate

on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

permissions:
  contents: read
  pull-requests: write

jobs:
  security-gate:
    if: github.event_name != 'pull_request' || github.event.pull_request.draft == false
    uses: raas95/secret-hub-private/.github/workflows/security-gate.yml@main
    with:
      trufflehog_results: verified,unverified,unknown
    secrets:
      TELEGRAM_TOKEN: ${{ secrets.TELEGRAM_TOKEN }}
      TELEGRAM_CHAT_ID: ${{ secrets.TELEGRAM_CHAT_ID }}
```
