# secret-hub-private

Centralized Security Gate (reusable GitHub Actions workflow) for private repositories owned by `raas95`:

- **Secret Scan**: TruffleHog (`verified` by default, configurable via `trufflehog_results` input)
- **Code Scan 1 (Semgrep)**: AST/pattern-based SAST (`p/default p/security-audit p/owasp-top-ten` + built-in custom rules without copying `.semgrep.yml` into caller repos)
- **Code Scan 2 (Joern)**: Code Property Graph (CPG) SAST via `joern-scan` (QueryDB) + interprocedural taint-flow analysis (`ossdataflow` `reachableByFlows` for SQLi, Command Injection, Code Injection, Path Traversal, and SSRF)
- **Dependency & Secret Scan**: Trivy (`HIGH,CRITICAL`, builds an ephemeral lockfile when only `package.json` exists, queries package registries, and verifies candidate upgrades against Trivy DB to recommend the latest CVE-free version)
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
