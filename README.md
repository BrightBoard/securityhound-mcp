# Security Hound

Local-first application security MCP server and standalone CLI. Stops poisoned AI tools, vulnerable dependencies, code bugs, domain spoofing, and unverified 2FA gaps before they turn into breaches.

- **Website:** https://securityhound.dev
- **Trust & Data Flow:** https://securityhound.dev/trust.html
- **Benchmarks:** https://securityhound.dev/benchmarks.html
- **Zero dependencies:** Pure Node.js (`>= 20`), MIT licensed deterministic scanner. Source code stays on your machine.

## Quick start

### Claude Code
```bash
claude mcp add securityhound -- npx -y github:BrightBoard/securityhound-mcp
```

### Codex
```bash
codex mcp add securityhound -- npx -y github:BrightBoard/securityhound-mcp
```

### Terminal or CI (no MCP needed)
```bash
npx -y github:BrightBoard/securityhound-mcp scan . --fail-on high
npx -y github:BrightBoard/securityhound-mcp deps . --offline
npx -y github:BrightBoard/securityhound-mcp check-pkg npm lodash
npx -y github:BrightBoard/securityhound-mcp live https://example.com
npx -y github:BrightBoard/securityhound-mcp ai-tools .
npx -y github:BrightBoard/securityhound-mcp pin . && npx -y github:BrightBoard/securityhound-mcp pin . --verify
npx -y github:BrightBoard/securityhound-mcp guard install
npx -y github:BrightBoard/securityhound-mcp workstation
npx -y github:BrightBoard/securityhound-mcp accounts --cli-checks
npx -y github:BrightBoard/securityhound-mcp report . --out security-coverage-report.html
```

See [examples/github-action.yml](./examples/github-action.yml) for a copy-paste GitHub Actions workflow.

## MCP tools

1. `securityhound_scan_repo` — Cross-file static code security audit with low-noise false-positive filtering and coverage receipt.
2. `securityhound_audit_deps` — Audits 11 lockfile ecosystems (npm, pnpm, yarn, Python, Go, Rust, PHP, Java) via OSV (opt-out with `checkOsv: false`), plus supply-chain `.pth`/lifecycle hooks and script SRI.
3. `securityhound_audit_live` — Passive HTTPS/TLS, security headers, CORS, DNS email-spoofing posture (SPF/DMARC/CAA), and exposed-file check (blocks private/loopback SSRF targets).
4. `securityhound_audit_mcp_config` — Detects poisoned MCP configs, prompt-injection descriptions, overbroad agent permissions, and dangerous local skill hooks.
5. `securityhound_audit_workstation` — Local crown-jewels audit for plaintext tokens on disk, loose credential permissions, unencrypted SSH keys, wildcard network listeners, and OS hardening posture (zero secret values printed).
6. `securityhound_audit_attack_surface` — Blast-radius 2FA/Passkey risk mapper across 42 critical services from anonymized email-header domains, MFA evidence, and optional read-only CLI checks, with direct 1-click 2FA links.
7. `securityhound_test_tenant_isolation` — Non-destructive staging verification for cross-tenant IDOR and OAuth CSRF/redirect flaws.
8. `securityhound_verify_fix` — Re-scans patched files and optionally runs your local test command to prove zero regressions.
9. `securityhound_check_package` — Pre-install npm/PyPI package firewall catching typosquatting, AI slopsquatting, <7-day quarantine releases, and suspicious install scripts before `npm install` or `pip install`.
10. `securityhound_receipt` — Generates a one-page OWASP Top 10 / SOC 2 CC7.1 coverage report with SHA-256 attestation digest and plain-English blind spots.

## Privacy & scope

- **Source code never leaves your machine.** All static scanning, workstation checks, and MCP config auditing run locally over stdio.
- **No silent remote uploads.** `securityhound_audit_deps` queries `api.osv.dev` with public package names and versions only (disable with `checkOsv: false` or `--offline`). Optional local Judge model verification is enforced loopback-only (`127.0.0.1`) unless explicitly overridden.
- **Honest scope:** Security Hound is an automated local security scanner and coverage reporter, not a formal penetration test or legal compliance certification.

Built by BrightBoard AS (Org. no. 935 969 034 · Oslo, Norway). Security contact: `security@securityhound.dev`.
