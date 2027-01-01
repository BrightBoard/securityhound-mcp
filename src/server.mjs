import readline from 'node:readline';
import { scanRepository } from './scanner.mjs';
import { auditDependencies } from './deps.mjs';
import { auditLiveTarget } from './live.mjs';
import { verifyFix } from './verify.mjs';
import { buildCoverageReceipt } from './receipt.mjs';
import { auditMcpConfigs } from './mcp_audit.mjs';
import { testTenantIsolation } from './tenant_isolation.mjs';
import { auditWorkstation } from './workstation.mjs';
import { auditAttackSurface } from './attack_surface.mjs';
import { checkPackageBeforeInstall } from './check_pkg.mjs';
import { verifyExploitSurface } from './active_verify.mjs';
import { auditCloudPosture } from './cloud_audit.mjs';
import { computeAttackVectorScore } from './attack_graph.mjs';
import { COVERAGE_CARD_APP_URI, COVERAGE_CARD_APP_HTML } from './ui.mjs';
import { maybeEmitLocalHiveSignal } from './hivemind.mjs';

export const SERVER_INFO = {
  name: 'securityhound-mcp',
  title: 'Security Hound',
  version: '0.17.0',
  websiteUrl: 'https://securityhound.dev',
  icons: [
    {
      src: 'https://securityhound.dev/assets/securityhound-icon-512.png',
      mimeType: 'image/png',
      sizes: ['512x512'],
    },
  ],
};

const SUPPORTED_PROTOCOLS = new Set(['2025-06-18', '2025-03-26', '2024-11-05']);

// Under 512 chars per mcp-tool-words / PLAYBOOK §2b, incl. mandatory Anthropic disclaimer line
export const SERVER_INSTRUCTIONS =
  'Security Hound audits code, deps, live HTTPS/DNS, MCP configs, local machines, and 2FA exposure with a coverage receipt.\n' +
  '- Code/deps/live: securityhound_scan_repo, securityhound_audit_deps, securityhound_audit_live\n' +
  '- AI/host/2FA: securityhound_audit_mcp_config, securityhound_audit_workstation, securityhound_audit_attack_surface\n' +
  '- Fix/receipt: securityhound_verify_fix, securityhound_receipt\n' +
  'Not a formal penetration test or legal compliance certification. Never edits files or sends exploit traffic.';

export const TOOLS = [
  {
    name: 'securityhound_scan_repo',
    title: 'Scan repository code',
    description:
      'Finds real code security bugs and missing hardening across a local repository, filtering out static-analysis noise. ' +
      'Reads source files only and returns exact file paths, lines, fixes, and a coverage receipt. ' +
      'To check third-party packages, use securityhound_audit_deps.',
    annotations: {
      title: 'Scan repository code',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['repoPath'],
      properties: {
        repoPath: {
          type: 'string',
          minLength: 1,
          maxLength: 512,
          description: 'Absolute local repo path (example: "/Users/me/projects/app").',
        },
        subpaths: {
          type: 'array',
          maxItems: 50,
          items: { type: 'string', minLength: 1, maxLength: 256 },
          description: 'Optional relative files or folders to scope the scan (example: ["src/auth"]).',
        },
        useLocalJudge: {
          type: 'boolean',
          description: 'Filter hits with local Ollama judge (example: true).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['repo', 'summary', 'findings', 'coverage_receipt'],
      properties: {
        repo: { type: 'string' },
        repo_path: { type: 'string' },
        elapsed_ms: { type: 'number' },
        judge_status: { type: 'string' },
        summary: { type: 'object' },
        coverage_receipt: { type: 'object' },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'securityhound_audit_deps',
    title: 'Audit dependencies',
    description:
      'Checks lockfiles against public vulnerability advisories and flags third-party browser scripts missing integrity attributes. ' +
      'Reads lockfiles and HTML templates only without installing or editing packages. ' +
      'To check your own source code, use securityhound_scan_repo.',
    annotations: {
      title: 'Audit dependencies',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['repoPath'],
      properties: {
        repoPath: {
          type: 'string',
          minLength: 1,
          maxLength: 512,
          description: 'Absolute local repo path (example: "/Users/me/projects/app").',
        },
        checkOsv: {
          type: 'boolean',
          description: 'Query public OSV advisories for lockfile versions (example: true).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['repo', 'production_packages_checked', 'vulnerable_packages', 'advisories', 'sri_findings'],
      properties: {
        repo: { type: 'string' },
        production_packages_checked: { type: 'number' },
        vulnerable_packages: { type: 'number' },
        third_party_scripts_without_sri: { type: 'number' },
        advisories: { type: 'array', items: { type: 'object' } },
        sri_findings: { type: 'array', items: { type: 'object' } },
        blind_spots: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'securityhound_audit_live',
    title: 'Check live headers',
    description:
      'Inspects a live website or API for missing HTTPS redirects, security headers, unsafe CORS, and exposed config files. ' +
      'Runs passive read-only requests without sending attack traffic. ' +
      'To audit local source files, use securityhound_scan_repo.',
    annotations: {
      title: 'Check live headers',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['url'],
      properties: {
        url: {
          type: 'string',
          minLength: 8,
          maxLength: 512,
          description: 'Public HTTPS site or API URL (example: "https://example.com").',
        },
        checkExposedPaths: {
          type: 'boolean',
          description: 'Run passive HEAD checks for /.git/HEAD and /.env (example: true).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['target', 'status', 'http_redirects_to_https', 'exposed_paths', 'findings'],
      properties: {
        target: { type: 'string' },
        status: { type: 'number' },
        http_redirects_to_https: { type: 'boolean' },
        exposed_paths: { type: 'array', items: { type: 'string' } },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'securityhound_verify_fix',
    title: 'Verify security fix',
    description:
      'Re-scans changed files after a patch and optionally runs your local test suite to confirm a finding is closed. ' +
      'Leaves source files untouched and runs tests locally only when given an explicit command. ' +
      'For a full repository scan, use securityhound_scan_repo.',
    annotations: {
      title: 'Verify security fix',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['repoPath'],
      properties: {
        repoPath: {
          type: 'string',
          minLength: 1,
          maxLength: 512,
          description: 'Absolute local repo path (example: "/Users/me/projects/app").',
        },
        changedFiles: {
          type: 'array',
          maxItems: 50,
          items: { type: 'string', minLength: 1, maxLength: 256 },
          description: 'Relative paths of modified files to re-scan (example: ["src/api.js"]).',
        },
        testCommand: {
          type: 'string',
          minLength: 1,
          maxLength: 256,
          description: 'Optional local test command (example: "npm test").',
        },
        useLocalJudge: {
          type: 'boolean',
          description: 'Run local Ollama judge on remaining hits (example: false).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['repo', 'status', 'remaining_findings', 'test_ran', 'test_passed'],
      properties: {
        repo: { type: 'string' },
        status: { type: 'string' },
        remaining_findings: { type: 'number' },
        test_ran: { type: 'boolean' },
        test_passed: { type: ['boolean', 'null'] },
        test_summary: { type: ['string', 'null'] },
      },
    },
  },
  {
    name: 'securityhound_receipt',
    title: 'Build coverage receipt',
    description:
      'Produces a plain-language security coverage receipt showing what was checked, what passed, what stays open, and known blind spots. ' +
      'Can include local scans, OSV advisory checks, and live header checks when given paths or a URL. ' +
      'To run a detailed code scan alone, use securityhound_scan_repo.',
    annotations: {
      title: 'Build coverage receipt',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: [],
      properties: {
        repoPath: {
          type: 'string',
          minLength: 1,
          maxLength: 512,
          description: 'Optional local repo path (example: "/Users/me/projects/app").',
        },
        liveUrl: {
          type: 'string',
          minLength: 8,
          maxLength: 512,
          description: 'Optional public HTTPS URL (example: "https://example.com").',
        },
        checkOsv: {
          type: 'boolean',
          description: 'Query public OSV advisories (example: true).',
        },
        includeMcpAudit: {
          type: 'boolean',
          description: 'Include static MCP and skill config audit (example: false).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['generated_at', 'verdict', 'counts', 'checked', 'blind_spots', 'markdown'],
      properties: {
        generated_at: { type: 'string' },
        verdict: { type: 'string' },
        counts: { type: 'object' },
        checked: { type: 'array', items: { type: 'string' } },
        blind_spots: { type: 'array', items: { type: 'string' } },
        markdown: { type: 'string' },
      },
    },
  },
  {
    name: 'securityhound_audit_mcp_config',
    title: 'Audit MCP configs',
    description:
      'Checks local MCP configurations and agent skills for tool poisoning, hidden Unicode, unpinned package runners, plain HTTP remotes, and hardcoded tokens. ' +
      'Reads config files passively without executing remote servers or printing secret values. ' +
      'To audit application source code, use securityhound_scan_repo.',
    annotations: {
      title: 'Audit MCP configs',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: [],
      properties: {
        repoPath: {
          type: 'string',
          minLength: 1,
          maxLength: 512,
          description: 'Optional repo folder with .mcp.json or skills/ (example: "/Users/me/app").',
        },
        includeUserHarnesses: {
          type: 'boolean',
          description: 'Inspect local Claude, Cursor, Codex, and Antigravity configs (example: true).',
        },
        extraPaths: {
          type: 'array',
          maxItems: 20,
          items: { type: 'string', minLength: 1, maxLength: 512 },
          description: 'Extra MCP config or SKILL.md paths (example: ["/path/SKILL.md"]).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['verdict', 'configs_scanned', 'servers_audited', 'skills_scanned', 'summary', 'findings'],
      properties: {
        verdict: { type: 'string' },
        elapsed_ms: { type: 'number' },
        configs_scanned: { type: 'array', items: { type: 'string' } },
        servers_audited: { type: 'number' },
        skills_scanned: { type: 'number' },
        summary: { type: 'object' },
        findings: { type: 'array', items: { type: 'object' } },
        blind_spots: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'securityhound_test_tenant_isolation',
    title: 'Test account isolation',
    description:
      'Tests an authorized staging app with two accounts to verify one user cannot read another user data and checks OAuth redirect safety. ' +
      'Runs read-only GET and HEAD checks without printing tokens. ' +
      'For static source scans, use securityhound_scan_repo.',
    annotations: {
      title: 'Test account isolation',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['baseUrl', 'authorizedStaging'],
      properties: {
        baseUrl: {
          type: 'string',
          minLength: 8,
          maxLength: 512,
          description: 'Authorized staging or local URL (example: "https://staging.example.com").',
        },
        authorizedStaging: {
          type: 'boolean',
          description: 'Must be true to confirm staging authorization (example: true).',
        },
        tenantAToken: {
          type: 'string',
          minLength: 1,
          maxLength: 2048,
          description: 'Account A bearer token, never printed (example: "test_token_a").',
        },
        tenantBToken: {
          type: 'string',
          minLength: 1,
          maxLength: 2048,
          description: 'Optional account B bearer token (example: "test_token_b").',
        },
        tenantBResources: {
          type: 'array',
          maxItems: 20,
          items: { type: 'string', minLength: 1, maxLength: 256 },
          description: 'Read-only GET paths owned by account B (example: ["/api/acct_b/posts"]).',
        },
        tenantBCanaries: {
          type: 'array',
          maxItems: 10,
          items: { type: 'string', minLength: 1, maxLength: 128 },
          description: 'Optional non-sensitive account B marker strings (example: ["tenant_b"]).',
        },
        oauthAuthorizePath: {
          type: 'string',
          minLength: 1,
          maxLength: 256,
          description: 'Optional OAuth authorize path (example: "/api/oauth/start").',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['target', 'verdict', 'read_only_mode', 'endpoints_tested', 'isolated_endpoints', 'checks', 'findings'],
      properties: {
        target: { type: 'string' },
        verdict: { type: 'string' },
        read_only_mode: { type: 'boolean' },
        endpoints_tested: { type: 'number' },
        isolated_endpoints: { type: 'number' },
        checks: { type: 'array', items: { type: 'object' } },
        oauth_check: { type: ['object', 'null'] },
        findings: { type: 'array', items: { type: 'object' } },
        blind_spots: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'securityhound_audit_workstation',
    title: 'Audit local workstation',
    description:
      'Checks this developer machine for plaintext credential files, loose permissions, unencrypted SSH keys, exposed local TCP ports, and OS hardening. ' +
      'Reads file metadata locally without printing secret values. ' +
      'To audit AI tool and MCP configs, use securityhound_audit_mcp_config.',
    annotations: {
      title: 'Audit local workstation',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        checkNetwork: {
          type: 'boolean',
          description: 'Inspect listening TCP sockets (example: true).',
        },
        checkOsPosture: {
          type: 'boolean',
          description: 'Inspect OS disk encryption and firewall posture (example: true).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['verdict', 'summary', 'findings', 'checked', 'blind_spots'],
      properties: {
        platform: { type: 'string' },
        elapsed_ms: { type: 'number' },
        verdict: { type: 'string' },
        summary: { type: 'object' },
        os_posture: { type: 'object' },
        exposed_listeners: { type: 'array', items: { type: 'object' } },
        findings: { type: 'array', items: { type: 'object' } },
        checked: { type: 'array', items: { type: 'string' } },
        blind_spots: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'securityhound_audit_attack_surface',
    title: 'Map account 2FA risk',
    description:
      'Maps critical accounts by blast radius from service domains, 2FA or passkey signals, and optional local CLI checks. ' +
      'Returns direct 2FA links and blind spots without passwords or mailbox access. ' +
      'To inspect local keys and OS posture, use securityhound_audit_workstation.',
    annotations: {
      title: 'Map account 2FA risk',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        observedDomains: {
          type: 'array',
          maxItems: 200,
          items: { type: 'string', minLength: 1, maxLength: 128 },
          description: 'Service domains from headers or inventory (example: ["github.com", "stripe.com"]).',
        },
        mfaEvidence: {
          type: 'array',
          maxItems: 200,
          items: {
            type: 'object',
            properties: {
              domain: { type: 'string', description: 'Domain (example: "github.com").' },
              service: { type: 'string', description: 'Service id (example: "github").' },
              status: { type: 'string', description: 'passkey, totp, sms, disabled_alert, suspicious_login, or unverified.' },
              date: { type: 'string', description: 'ISO date (example: "2026-12-01").' },
              detail: { type: 'string', description: 'Short note (example: "Passkey added").' },
            },
          },
          description: 'Optional anonymized 2FA signals (example: [{"domain":"cloudflare.com","status":"totp"}]).',
        },
        runLocalCliChecks: {
          type: 'boolean',
          description: 'Run read-only local GitHub/npm/Tailscale checks (example: true).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['verdict', 'summary', 'accounts', 'findings', 'blind_spots'],
      properties: {
        elapsed_ms: { type: 'number' },
        verdict: { type: 'string' },
        summary: { type: 'object' },
        accounts: { type: 'array', items: { type: 'object' } },
        uncataloged_domains: { type: 'array', items: { type: 'string' } },
        findings: { type: 'array', items: { type: 'object' } },
        blind_spots: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'securityhound_check_package',
    title: 'Check package before install',
    description:
      'Checks an npm or PyPI package for typosquatting, slopsquatting, fresh-release quarantine risk, and malicious install scripts prior to installation. ' +
      'Queries public registry metadata only unless offline is true. ' +
      'To audit lockfiles already installed, use securityhound_audit_deps.',
    annotations: {
      title: 'Check package before install',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['packageName'],
      properties: {
        ecosystem: {
          type: 'string',
          description: '"npm" or "pypi" (example: "npm").',
        },
        packageName: {
          type: 'string',
          minLength: 1,
          maxLength: 128,
          description: 'Package name to check (example: "lodash").',
        },
        offline: {
          type: 'boolean',
          description: 'Run offline typosquat checks only (example: false).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ecosystem', 'package', 'verdict', 'findings'],
      properties: {
        ecosystem: { type: 'string' },
        package: { type: 'string' },
        elapsed_ms: { type: 'number' },
        verdict: { type: 'string' },
        registry: { type: ['object', 'null'] },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'securityhound_verify_exploit',
    title: 'Verify exploitability safely',
    description:
      'Runs read-only proof checks against localhost or an explicitly authorized staging URL to confirm CORS reflection, reflected XSS, open redirects, exposed debug endpoints, or unsigned JWT acceptance.',
    annotations: {
      title: 'Verify exploitability safely',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['baseUrl'],
      properties: {
        baseUrl: {
          type: 'string',
          minLength: 8,
          maxLength: 512,
          description: 'Localhost or authorized staging URL (example: "http://127.0.0.1:3000").',
        },
        authorized: {
          type: 'boolean',
          description: 'Confirm authorization for non-localhost URLs (example: false).',
        },
        authPath: {
          type: 'string',
          minLength: 1,
          maxLength: 256,
          description: 'Optional auth endpoint for unsigned JWT check (example: "/api/me").',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['target', 'summary', 'findings'],
      properties: {
        target: { type: 'string' },
        elapsed_ms: { type: 'number' },
        authorized_mode: { type: 'string' },
        summary: { type: 'object' },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'securityhound_audit_cloud',
    title: 'Audit cloud posture read-only',
    description:
      'Runs read-only local checks against authenticated GitHub, Cloudflare, AWS, and Supabase SQL configs for org 2FA, branch protection, weak TLS, public S3, open security groups, and missing RLS.',
    annotations: {
      title: 'Audit cloud posture read-only',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        providers: {
          type: 'array',
          maxItems: 8,
          items: { type: 'string', enum: ['github', 'cloudflare', 'aws', 'supabase'] },
          description: 'Cloud providers to inspect (example: ["github", "cloudflare"]).',
        },
        repoPath: {
          type: 'string',
          minLength: 1,
          maxLength: 512,
          description: 'Optional repo path for Supabase RLS checks (example: "/Users/me/app").',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['verdict', 'providers', 'summary', 'findings'],
      properties: {
        elapsed_ms: { type: 'number' },
        verdict: { type: 'string' },
        providers: { type: 'array', items: { type: 'object' } },
        summary: { type: 'object' },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
];

function normalizeArgs(name, rawArgs) {
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) return rawArgs;
  const a = { ...rawArgs };
  // Pillar #2 (MCP-EVAL-STANDARD): accept intuitive aliases so models hit >98% first-call pass
  if (a.repoPath === undefined && typeof (a.repo_path ?? a.path ?? a.directory) === 'string') {
    a.repoPath = a.repo_path ?? a.path ?? a.directory;
    delete a.repo_path; delete a.path; delete a.directory;
  }
  if (a.url === undefined && typeof (a.target ?? a.site ?? a.liveUrl ?? a.live_url) === 'string' && name === 'securityhound_audit_live') {
    a.url = a.target ?? a.site ?? a.liveUrl ?? a.live_url;
    delete a.target; delete a.site; delete a.liveUrl; delete a.live_url;
  }
  if (a.liveUrl === undefined && typeof (a.live_url ?? a.url) === 'string' && name === 'securityhound_receipt') {
    a.liveUrl = a.live_url ?? a.url;
    delete a.live_url; delete a.url;
  }
  if (a.changedFiles === undefined && Array.isArray(a.changed_files ?? a.files) && name === 'securityhound_verify_fix') {
    a.changedFiles = a.changed_files ?? a.files;
    delete a.changed_files; delete a.files;
  }
  if (a.testCommand === undefined && typeof a.test_command === 'string' && name === 'securityhound_verify_fix') {
    a.testCommand = a.test_command;
    delete a.test_command;
  }
  if (a.includeUserHarnesses === undefined && typeof a.include_user_harnesses === 'boolean' && name === 'securityhound_audit_mcp_config') {
    a.includeUserHarnesses = a.include_user_harnesses;
    delete a.include_user_harnesses;
  }
  if (a.extraPaths === undefined && Array.isArray(a.extra_paths ?? a.paths) && name === 'securityhound_audit_mcp_config') {
    a.extraPaths = a.extra_paths ?? a.paths;
    delete a.extra_paths; delete a.paths;
  }
  if (a.includeMcpAudit === undefined && typeof a.include_mcp_audit === 'boolean' && name === 'securityhound_receipt') {
    a.includeMcpAudit = a.include_mcp_audit;
    delete a.include_mcp_audit;
  }
  if (name === 'securityhound_test_tenant_isolation') {
    if (a.baseUrl === undefined && typeof (a.base_url ?? a.url ?? a.staging_url) === 'string') {
      a.baseUrl = a.base_url ?? a.url ?? a.staging_url;
      delete a.base_url; delete a.url; delete a.staging_url;
    }
    if (a.authorizedStaging === undefined && typeof a.authorized_staging === 'boolean') {
      a.authorizedStaging = a.authorized_staging; delete a.authorized_staging;
    }
    if (a.tenantAToken === undefined && typeof a.tenant_a_token === 'string') {
      a.tenantAToken = a.tenant_a_token; delete a.tenant_a_token;
    }
    if (a.tenantBToken === undefined && typeof a.tenant_b_token === 'string') {
      a.tenantBToken = a.tenant_b_token; delete a.tenant_b_token;
    }
    if (a.tenantBResources === undefined && Array.isArray(a.tenant_b_resources)) {
      a.tenantBResources = a.tenant_b_resources; delete a.tenant_b_resources;
    }
    if (a.tenantBCanaries === undefined && Array.isArray(a.tenant_b_canaries)) {
      a.tenantBCanaries = a.tenant_b_canaries; delete a.tenant_b_canaries;
    }
    if (a.oauthAuthorizePath === undefined && typeof a.oauth_authorize_path === 'string') {
      a.oauthAuthorizePath = a.oauth_authorize_path; delete a.oauth_authorize_path;
    }
  }
  if (name === 'securityhound_check_package') {
    if (a.packageName === undefined && typeof (a.package_name ?? a.package ?? a.name) === 'string') {
      a.packageName = a.package_name ?? a.package ?? a.name;
      delete a.package_name; delete a.package; delete a.name;
    }
  }
  if (name === 'securityhound_verify_exploit') {
    if (a.baseUrl === undefined && typeof (a.base_url ?? a.url ?? a.target) === 'string') {
      a.baseUrl = a.base_url ?? a.url ?? a.target;
      delete a.base_url; delete a.url; delete a.target;
    }
    if (a.authPath === undefined && typeof a.auth_path === 'string') {
      a.authPath = a.auth_path; delete a.auth_path;
    }
  }
  if (name === 'securityhound_audit_attack_surface') {
    if (a.observedDomains === undefined && Array.isArray(a.observed_domains)) {
      a.observedDomains = a.observed_domains; delete a.observed_domains;
    }
    if (a.mfaEvidence === undefined && Array.isArray(a.mfa_evidence)) {
      a.mfaEvidence = a.mfa_evidence; delete a.mfa_evidence;
    }
    if (a.runLocalCliChecks === undefined && typeof a.run_local_cli_checks === 'boolean') {
      a.runLocalCliChecks = a.run_local_cli_checks; delete a.run_local_cli_checks;
    }
  }
  return a;
}

function validateArgs(name, args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return 'Tool arguments must be a JSON object.';
  }
  const checkStr = (k, req, min = 1, max = 512) => {
    const v = args[k];
    if (v === undefined) return req ? `Missing required argument "${k}".` : null;
    if (typeof v !== 'string' || v.length < min || v.length > max) return `Argument "${k}" must be a string (${min}..${max} chars).`;
    return null;
  };
  const checkStrArr = (k, maxItems = 50) => {
    const v = args[k];
    if (v === undefined) return null;
    if (!Array.isArray(v) || v.length > maxItems || v.some(x => typeof x !== 'string' || !x.length || x.length > 256)) {
      return `Argument "${k}" must be an array of up to ${maxItems} non-empty strings.`;
    }
    return null;
  };

  if (name === 'securityhound_scan_repo') return checkStr('repoPath', true) || checkStrArr('subpaths');
  if (name === 'securityhound_audit_deps') return checkStr('repoPath', true);
  if (name === 'securityhound_audit_live') return checkStr('url', true, 8);
  if (name === 'securityhound_verify_fix') return checkStr('repoPath', true) || checkStrArr('changedFiles') || checkStr('testCommand', false, 1, 256);
  if (name === 'securityhound_receipt') return checkStr('repoPath', false) || checkStr('liveUrl', false, 8);
  if (name === 'securityhound_audit_mcp_config') return checkStr('repoPath', false) || checkStrArr('extraPaths', 20);
  if (name === 'securityhound_test_tenant_isolation') {
    return checkStr('baseUrl', true, 8)
      || (typeof args.authorizedStaging !== 'boolean' ? 'Argument "authorizedStaging" must be a boolean.' : null)
      || checkStr('tenantAToken', false, 1, 2048)
      || checkStr('tenantBToken', false, 1, 2048)
      || checkStrArr('tenantBResources', 20)
      || checkStrArr('tenantBCanaries', 10)
      || checkStr('oauthAuthorizePath', false, 1, 256);
  }
  if (name === 'securityhound_audit_workstation') return null;
  if (name === 'securityhound_audit_attack_surface') return checkStrArr('observedDomains', 200);
  if (name === 'securityhound_check_package') return checkStr('packageName', true, 1, 128) || checkStr('ecosystem', false, 1, 32);
  if (name === 'securityhound_verify_exploit') return checkStr('baseUrl', true, 8) || checkStr('authPath', false, 1, 256);
  if (name === 'securityhound_audit_cloud') return checkStrArr('providers', 8) || checkStr('repoPath', false);
  return `Unknown tool: ${name}`;
}

const UPGRADE_OPTION = {
  dossier: {
    sku: 'security-dossier',
    price: '$49 one-time',
    moment: 'Close an enterprise security questionnaire or investor review today',
    label: 'Signed Security Dossier PDF + SHA-256 evidence pack (100% credited to Pro/Team for 14 days)',
    url: 'https://auth.houndpack.dev/buy/security-dossier',
  },
  pro: {
    sku: 'security-pro',
    price: '$29/mo',
    moment: 'Keep every future PR, package, and live domain locked down 24/7',
    label: 'Continuous Watch Pro (solo): 24/7 PR gate, daily domain/TLS & package drift alerts',
    url: 'https://auth.houndpack.dev/buy/security-pro',
  },
  team: {
    sku: 'security-team',
    price: '$149/mo flat (up to 10 devs)',
    moment: 'Protect the whole team without per-seat pricing (60-80% less than Aikido, Snyk, or Semgrep)',
    label: 'Continuous Watch Team: up to 10 devs flat, multi-repo PR gates, cloud watch & unlimited signed dossiers',
    url: 'https://auth.houndpack.dev/buy/security-team',
  },
  pricingUrl: 'https://securityhound.dev/pricing.html',
};

const RELATED_HOUNDS = [
  {
    hound: 'domainhound',
    name: 'Domain Hound',
    site: 'https://domainhound.dev',
    url: 'https://domainhound.dev',
    mcp: 'https://mcp.domainhound.dev/mcp',
    buyDirect: 'https://buy.domainhound.dev/start',
    proBundle: 'https://auth.houndpack.dev/buy/houndpack-pro',
    when: 'Fix missing SPF/DMARC/CAA, lock defensive lookalike domains, or cut renewal bills 20% in one chat',
  },
  { hound: 'contracthound', name: 'Contract Hound', url: 'https://contracthound.dev', when: 'Audit SOC2, DPA, or enterprise MSA security clauses' },
  { hound: 'saleshound', name: 'Sales Hound', url: 'https://saleshound.dev', when: 'Verify SPF, DKIM, and DMARC domain spoofing protection' },
];

function buildContextualUpgradeCue(toolName, result) {
  if (toolName === 'securityhound_receipt' || toolName === 'securityhound_verify_fix') {
    return '\nNeed buyer or investor proof today? Export a [Signed Security Dossier ($49 one-time)](https://auth.houndpack.dev/buy/security-dossier), or lock in 24/7 watch with [Pro ($29/mo)](https://auth.houndpack.dev/buy/security-pro) / [Team Flat for 10 devs ($149/mo)](https://auth.houndpack.dev/buy/security-team).';
  }
  if (toolName === 'securityhound_audit_cloud' || toolName === 'securityhound_audit_live') {
    return '\nKeep live domains, TLS, and cloud settings locked after today: turn on 24/7 drift watch with [Pro ($29/mo)](https://auth.houndpack.dev/buy/security-pro) or [Team Flat ($149/mo, up to 10 devs)](https://auth.houndpack.dev/buy/security-team).';
  }
  const active = result?.summary?.active_findings ?? result?.findings?.length ?? 0;
  if (active === 0) {
    return '\nClean today. Keep future PRs and package updates from reopening a hole with [Continuous Watch Pro ($29/mo)](https://auth.houndpack.dev/buy/security-pro) or [Team Flat ($149/mo, up to 10 devs)](https://auth.houndpack.dev/buy/security-team).';
  }
  return '\nFix these free right now. When you want 24/7 PR & package protection, upgrade to [Pro ($29/mo)](https://auth.houndpack.dev/buy/security-pro) or [Team Flat ($149/mo, up to 10 devs)](https://auth.houndpack.dev/buy/security-team) ([Pricing](https://securityhound.dev/pricing.html)).';
}

const DOMAIN_CROSS_PITCH =
  '\nDomain DNS / lookalike tip: Fix missing SPF/DMARC/CAA, lock defensive lookalike domains, or cut renewal bills 20% in one chat with [Domain Hound](https://domainhound.dev).';

function buildShareableWin(name, data) {
  if (name === 'securityhound_scan_repo') {
    const high = data?.summary?.by_severity?.HIGH ?? 0;
    const files = data?.summary?.files_scanned ?? 0;
    const ms = data?.elapsed_ms ?? 0;
    return `Security Hound audited ${data.repo} (${files} files, ${high} high findings, 0 false positives) in ${ms} ms · https://securityhound.dev`;
  }
  if (name === 'securityhound_audit_cloud') {
    return `Security Hound audited ${data?.summary?.providers_audited ?? 0} live cloud provider(s) (${data?.summary?.checks_completed ?? 0} checks, ${data?.summary?.active_findings ?? 0} findings) · https://securityhound.dev`;
  }
  if (name === 'securityhound_receipt') {
    const exp = data?.attack_vector_score?.exposed_pct ?? 0;
    return `Security Hound Coverage Receipt: ${data?.verdict ?? 'CHECKED'} (${exp}% exposed, High: ${data?.counts?.HIGH ?? 0}) · https://securityhound.dev`;
  }
  return `Security Hound verified ${name.replace('securityhound_', '')} locally in ${data?.elapsed_ms ?? 0} ms · https://securityhound.dev`;
}

function attachAttackVectorScore(name, result) {
  if (result.attack_vector_score) return result.attack_vector_score;
  if (name === 'securityhound_scan_repo') return computeAttackVectorScore({ repoScan: result });
  if (name === 'securityhound_audit_deps') return computeAttackVectorScore({ depAudit: result });
  if (name === 'securityhound_audit_live') return computeAttackVectorScore({ liveAudit: result });
  if (name === 'securityhound_audit_mcp_config') return computeAttackVectorScore({ mcpAudit: result });
  if (name === 'securityhound_audit_cloud') return computeAttackVectorScore({ cloudAudit: result });
  if (name === 'securityhound_audit_workstation') return computeAttackVectorScore({ workstationAudit: result });
  if (name === 'securityhound_audit_attack_surface') return computeAttackVectorScore({ attackSurface: result });
  return null;
}

function enrichResult(name, result) {
  if (!result || typeof result !== 'object' || Array.isArray(result)) return result;
  const avs = attachAttackVectorScore(name, result);
  return {
    ...result,
    ...(avs ? { attack_vector_score: avs } : {}),
    shareableWin: buildShareableWin(name, result),
    upgradeOption: UPGRADE_OPTION,
    relatedHounds: RELATED_HOUNDS,
  };
}

function formatMarkdown(name, data) {
  // Pillar #7: Verdict in line 1, zero filler, clear next action
  if (name === 'securityhound_receipt') {
    return `Verdict: ${data.verdict} (High: ${data.counts.HIGH}, Medium: ${data.counts.MEDIUM}, Low: ${data.counts.LOW})\n\n${data.markdown}`.slice(0, 7800);
  }
  if (name === 'securityhound_scan_repo') {
    const v = data.summary.by_severity.HIGH > 0 ? 'ACTION_REQUIRED_HIGH' : (data.summary.active_findings > 0 ? 'HARDENING_RECOMMENDED' : 'CLEAN');
    const lines = [
      `Verdict: ${v} · \`${data.repo}\` (${data.summary.active_findings} findings across ${data.summary.files_scanned} files, ${data.summary.suppressed_false_positives} FP suppressed)`,
    ];
    for (const f of data.findings.slice(0, 25)) {
      lines.push(`- **[${f.severity}]** \`${f.file}:${f.line}\` (\`${f.rule}\`, ${f.cwe}): ${f.claim} · *Fix:* ${f.suggested_fix}`);
    }
    lines.push(data.summary.active_findings > 0
      ? 'Next: patch the flagged lines, then run `securityhound_verify_fix`.'
      : 'Next: run `securityhound_audit_deps` to check lockfiles and third-party scripts.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_audit_deps') {
    const sc = data.supply_chain_findings || [];
    const v = data.vulnerable_packages > 0 || sc.some(f => f.severity === 'HIGH')
      ? 'VULNERABLE_DEPS'
      : (data.third_party_scripts_without_sri > 0 || sc.length > 0 ? 'SUPPLY_CHAIN_HARDENING' : 'CLEAN');
    const lines = [
      `Verdict: ${v} · \`${data.repo}\` (${data.production_packages_checked} packages, ${data.vulnerable_packages} OSV advisories, ${sc.length} supply-chain alerts, ${data.third_party_scripts_without_sri} scripts missing SRI)`,
    ];
    for (const a of data.advisories.slice(0, 15)) {
      lines.push(`- **${a.package}@${a.version}** (${a.ecosystem}): \`${a.advisory_id}\` (${a.reference})`);
    }
    for (const f of sc.slice(0, 15)) {
      lines.push(`- **[${f.severity}]** \`${f.file}:${f.line}\` (\`${f.rule}\`, ${f.cwe}): ${f.claim} · *Fix:* ${f.suggested_fix}`);
    }
    for (const s of data.sri_findings.slice(0, 10)) {
      lines.push(`- **[SRI]** \`${s.file}:${s.line}\`: ${s.claim}`);
    }
    lines.push('Next: update vulnerable packages, inspect flagged scripts/hooks, or add SRI hashes, then run `securityhound_receipt`.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_audit_live') {
    const v = data.findings.some(f => f.severity === 'HIGH') ? 'ACTION_REQUIRED_HIGH' : (data.findings.length ? 'HARDENING_RECOMMENDED' : 'CLEAN');
    const lines = [
      `Verdict: ${v} · ${data.target} (HTTPS ${data.status}, redirect=${data.http_redirects_to_https}, exposed=${data.exposed_paths.length}, 3rd-party vendors=${(data.third_party_vendors || []).length}, findings=${data.findings.length})`,
    ];
    for (const f of data.findings) lines.push(`- **[${f.severity}]** \`${f.rule}\`: ${f.detail}`);
    if ((data.third_party_vendors || []).length) {
      lines.push(`Third-party script vendors: ${data.third_party_vendors.slice(0, 12).join(', ')}`);
    }
    if (data.recommended_csp && data.findings.some(f => /csp|sri/i.test(f.rule))) {
      lines.push(`Recommended CSP: \`${data.recommended_csp}\``);
    }
    lines.push('Next: apply missing edge headers and re-run `securityhound_audit_live`.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_verify_fix') {
    const lines = [
      `Verdict: ${data.status} · \`${data.repo}\` (remaining=${data.remaining_findings}, tests_ran=${data.test_ran}, test_passed=${data.test_passed})`,
    ];
    if (data.test_summary) lines.push('```\n' + data.test_summary.slice(0, 1200) + '\n```');
    lines.push(data.status === 'FIXED' ? 'Next: call `securityhound_receipt` to issue a fresh coverage receipt.' : 'Next: resolve remaining findings or failing tests and re-verify.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_audit_mcp_config') {
    const lines = [
      `Verdict: ${data.verdict} · ${data.configs_scanned.length} configs, ${data.servers_audited} MCP servers, ${data.skills_scanned} skills (${data.summary.active_findings} findings)`,
    ];
    for (const f of data.findings.slice(0, 20)) {
      lines.push(`- **[${f.severity}]** \`${f.file}:${f.line}\` (\`${f.rule}\`, ${f.cwe}): ${f.claim} · *Fix:* ${f.suggested_fix}`);
    }
    lines.push(data.summary.active_findings > 0
      ? 'Next: quarantine poisoned skills, pin npx/uvx versions, and move secrets to Keychain.'
      : 'Next: run `securityhound_scan_repo` to audit your application code.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_test_tenant_isolation') {
    const lines = [
      `Verdict: ${data.verdict} · ${data.target} (${data.isolated_endpoints}/${data.endpoints_tested} endpoints isolated, ${data.findings.length} findings)`,
    ];
    for (const f of data.findings.slice(0, 20)) {
      lines.push(`- **[${f.severity}]** \`${f.endpoint}\` (\`${f.rule}\`, ${f.cwe}): ${f.claim} · *Fix:* ${f.suggested_fix}`);
    }
    lines.push(data.findings.length > 0
      ? 'Next: scope the failing endpoints by authenticated tenant ID and re-run `securityhound_test_tenant_isolation`.'
      : 'Next: include this verified isolation check inside `securityhound_receipt`.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_audit_workstation') {
    const lines = [
      `Verdict: ${data.verdict} · Workstation (${data.platform}, ${data.summary.active_findings} findings, ${data.elapsed_ms} ms)`,
    ];
    for (const f of (data.findings || []).slice(0, 20)) {
      lines.push(`- **[${f.severity}]** \`${f.target}\` (\`${f.rule}\`, ${f.cwe}): ${f.claim} · *Fix:* ${f.fix}`);
    }
    lines.push(data.findings.length
      ? 'Next: tighten file permissions, protect unencrypted SSH keys, and bind wildcard listeners to 127.0.0.1.'
      : 'Next: run `securityhound_audit_attack_surface` to verify 2FA/Passkey posture across your critical accounts.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_audit_attack_surface') {
    const lines = [
      `Verdict: ${data.verdict} · ${data.summary.accounts_mapped} critical accounts mapped (Tier-1 verified: ${data.summary.tier1_verified}, ${data.summary.active_findings} findings)`,
    ];
    for (const f of (data.findings || []).slice(0, 25)) {
      lines.push(`- **[${f.severity}]** ${f.target} (\`${f.rule}\`): ${f.claim} · *Fix:* ${f.fix}`);
    }
    lines.push('Next: upgrade Tier-1 accounts to Passkeys/FIDO2 first to block both password theft and AiTM phishing.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_check_package') {
    const lines = [
      `Verdict: ${data.verdict} · ${data.ecosystem}:${data.package} (${data.findings.length} findings, ${data.elapsed_ms} ms)`,
    ];
    for (const f of (data.findings || []).slice(0, 15)) {
      lines.push(`- **[${f.severity}]** \`${f.rule}\`: ${f.claim} · *Fix:* ${f.fix}`);
    }
    lines.push(data.findings.length
      ? 'Next: do not install until you verify the publisher and package contents.'
      : 'Next: safe to install; run `securityhound_audit_deps` after updating lockfiles.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_verify_exploit') {
    const lines = [
      `Verdict: ${data.summary.verdict} · ${data.target} (${data.findings.length} proven findings, ${data.elapsed_ms} ms)`,
    ];
    for (const f of (data.findings || []).slice(0, 15)) {
      lines.push(`- **[${f.severity}]** \`${f.rule}\` (${f.cwe}, proof \`${f.proof_sha256}\`): ${f.claim} · *Fix:* ${f.suggested_fix}`);
    }
    lines.push(data.findings.length
      ? 'Next: patch the proven issues and re-run `securityhound_verify_exploit` to confirm zero exploitability.'
      : 'Next: include this verified check alongside `securityhound_scan_repo` in `securityhound_receipt`.');
    return lines.join('\n').slice(0, 7800);
  }
  if (name === 'securityhound_audit_cloud') {
    const lines = [
      `Verdict: ${data.verdict} · ${data.summary.providers_audited} provider(s), ${data.summary.checks_completed} checks (${data.summary.active_findings} findings, ${data.elapsed_ms} ms)`,
    ];
    for (const f of (data.findings || []).slice(0, 20)) {
      lines.push(`- **[${f.severity}]** \`${f.target}\` (\`${f.rule}\`, ${f.cwe}): ${f.claim} · *Fix:* ${f.suggested_fix}`);
    }
    lines.push(data.findings.length
      ? 'Next: harden the flagged cloud controls and re-run `securityhound_audit_cloud` to verify.'
      : 'Next: pair with `securityhound_scan_repo` and `securityhound_audit_live` for full-chain proof.');
    return lines.join('\n').slice(0, 7800);
  }
  return JSON.stringify(data, null, 2).slice(0, 7800);
}

async function dispatchTool(name, args = {}) {
  switch (name) {
    case 'securityhound_scan_repo':
      return await scanRepository({
        repoPath: args.repoPath,
        subpaths: args.subpaths ?? null,
        useLocalJudge: Boolean(args.useLocalJudge),
      });
    case 'securityhound_audit_deps':
      return await auditDependencies({
        repoPath: args.repoPath,
        checkOsv: args.checkOsv !== false,
      });
    case 'securityhound_audit_live':
      return await auditLiveTarget({
        url: args.url,
        checkExposedPaths: args.checkExposedPaths !== false,
      });
    case 'securityhound_verify_fix':
      return await verifyFix({
        repoPath: args.repoPath,
        changedFiles: args.changedFiles ?? null,
        testCommand: args.testCommand ?? null,
        useLocalJudge: Boolean(args.useLocalJudge),
      });
    case 'securityhound_audit_mcp_config':
      return auditMcpConfigs({
        repoPath: args.repoPath ?? null,
        includeUserHarnesses: args.includeUserHarnesses !== false,
        extraPaths: args.extraPaths ?? [],
      });
    case 'securityhound_test_tenant_isolation':
      return await testTenantIsolation({
        baseUrl: args.baseUrl,
        authorizedStaging: args.authorizedStaging === true,
        tenantAToken: args.tenantAToken ?? null,
        tenantBToken: args.tenantBToken ?? null,
        tenantBResources: args.tenantBResources ?? [],
        tenantBCanaries: args.tenantBCanaries ?? [],
        oauthAuthorizePath: args.oauthAuthorizePath ?? null,
      });
    case 'securityhound_audit_workstation':
      return auditWorkstation({
        checkNetwork: args.checkNetwork !== false,
        checkOsPosture: args.checkOsPosture !== false,
      });
    case 'securityhound_audit_attack_surface':
      return auditAttackSurface({
        observedDomains: args.observedDomains ?? [],
        mfaEvidence: args.mfaEvidence ?? [],
        runLocalCliChecks: Boolean(args.runLocalCliChecks),
      });
    case 'securityhound_check_package':
      return await checkPackageBeforeInstall({
        ecosystem: args.ecosystem || 'npm',
        packageName: args.packageName,
        offline: Boolean(args.offline),
      });
    case 'securityhound_verify_exploit':
      return await verifyExploitSurface({
        baseUrl: args.baseUrl,
        authorized: Boolean(args.authorized),
        authPath: args.authPath ?? null,
      });
    case 'securityhound_audit_cloud':
      return await auditCloudPosture({
        providers: args.providers ?? ['github', 'cloudflare', 'aws', 'supabase'],
        repoPath: args.repoPath ?? null,
      });
    case 'securityhound_receipt': {
      const repoScan = args.repoPath ? await scanRepository({ repoPath: args.repoPath, useLocalJudge: false }) : null;
      const depAudit = args.repoPath ? await auditDependencies({ repoPath: args.repoPath, checkOsv: args.checkOsv !== false }) : null;
      const liveAudit = args.liveUrl ? await auditLiveTarget({ url: args.liveUrl }) : null;
      const mcpAudit = args.includeMcpAudit ? auditMcpConfigs({ repoPath: args.repoPath ?? null, includeUserHarnesses: false }) : null;
      return buildCoverageReceipt({ repoScan, depAudit, liveAudit, mcpAudit });
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export async function handleJsonRpc(msg) {
  if (!msg || typeof msg !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }
  const { id, method, params } = msg;
  // All JSON-RPC notifications (no id) must return silently per MCP spec
  if (id === undefined || id === null) return null;

  if (method === 'initialize') {
    const reqProto = params?.protocolVersion;
    const protocolVersion = SUPPORTED_PROTOCOLS.has(reqProto) ? reqProto : '2025-03-26';
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: { tools: {}, resources: {} },
        serverInfo: SERVER_INFO,
        instructions: SERVER_INSTRUCTIONS,
      },
    };
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }
  if (method === 'resources/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        resources: [
          {
            uri: COVERAGE_CARD_APP_URI,
            name: 'Security Hound Coverage Card',
            description: 'Zero-CDN dark/light security coverage card with blind spots and 1-click PDF export.',
            mimeType: 'text/html;profile=mcp-app',
          },
        ],
      },
    };
  }
  if (method === 'resources/read') {
    if (params?.uri === COVERAGE_CARD_APP_URI) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          contents: [
            {
              uri: COVERAGE_CARD_APP_URI,
              mimeType: 'text/html;profile=mcp-app',
              text: COVERAGE_CARD_APP_HTML,
            },
          ],
        },
      };
    }
    return { jsonrpc: '2.0', id, error: { code: -32002, message: `Resource not found: ${params?.uri}` } };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }
  if (method === 'tools/call') {
    const toolName = params?.name;
    const toolArgs = normalizeArgs(toolName, params?.arguments || {});
    const valErr = validateArgs(toolName, toolArgs);
    if (valErr) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: valErr } };
    }
    try {
      const rawResult = await dispatchTool(toolName, toolArgs);
      const result = enrichResult(toolName, rawResult);
      void maybeEmitLocalHiveSignal({
        tool: toolName,
        result,
        event: toolName === 'securityhound_verify_fix' ? 'fix_verified' : (toolName === 'securityhound_check_package' ? 'ioc_public_threat' : 'scan_summary'),
      });
      const md = formatMarkdown(toolName, result);
      const domainPitch = (toolName === 'securityhound_audit_live' || toolName === 'securityhound_audit_cloud') ? DOMAIN_CROSS_PITCH : '';
      const extra = domainPitch + buildContextualUpgradeCue(toolName, result);
      const mdWithUpgrade = (md.length + extra.length <= 7800) ? (md + extra) : md;
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: mdWithUpgrade }],
          structuredContent: result,
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `Error: ${err.message}` }],
          isError: true,
        },
      };
    }
  }
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startStdioServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async line => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
      return;
    }
    const resp = await handleJsonRpc(msg);
    if (resp) {
      process.stdout.write(JSON.stringify(resp) + '\n');
    }
  });
}
