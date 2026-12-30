import readline from 'node:readline';
import { scanRepository } from './scanner.mjs';
import { auditDependencies } from './deps.mjs';
import { auditLiveTarget } from './live.mjs';
import { verifyFix } from './verify.mjs';
import { buildCoverageReceipt } from './receipt.mjs';

export const SERVER_INFO = {
  name: 'securityhound-mcp',
  version: '0.1.0',
};

// Under 512 chars per mcp-tool-words / PLAYBOOK §2b
export const SERVER_INSTRUCTIONS =
  'Security Hound audits code, dependencies, and live sites with low noise and a coverage receipt.\n' +
  '- Scan local source code: securityhound_scan_repo\n' +
  '- Audit lockfiles and scripts: securityhound_audit_deps\n' +
  '- Check live HTTPS headers: securityhound_audit_live\n' +
  '- Re-scan and verify a fix: securityhound_verify_fix\n' +
  '- Build a coverage receipt: securityhound_receipt\n' +
  'Never edits files, never sends exploit traffic, and never uploads private code.';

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
          description: 'Absolute path to the local repository folder (example: "/Users/me/projects/my-app").',
        },
        subpaths: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional list of relative files or folders to scope the scan (example: ["src/auth", "wrangler.toml"]).',
        },
        useLocalJudge: {
          type: 'boolean',
          description: 'Optional flag to filter findings with a local Ollama logprob judge model (example: true).',
        },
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
          description: 'Absolute path to the local repository folder (example: "/Users/me/projects/my-app").',
        },
        checkOsv: {
          type: 'boolean',
          description: 'Whether to query the public OSV advisory database for pinned lockfile versions (example: true).',
        },
      },
    },
  },
  {
    name: 'securityhound_audit_live',
    title: 'Check live headers',
    description:
      'Inspects a live website or API for missing HTTPS redirects, security headers, unsafe CORS, and exposed config files. ' +
      'Runs passive read-only requests and never sends attack traffic. ' +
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
          description: 'Public HTTPS URL of the site or API to inspect (example: "https://example.com").',
        },
        checkExposedPaths: {
          type: 'boolean',
          description: 'Whether to run passive HEAD checks for /.git/HEAD, /.env, and /wrangler.toml (example: true).',
        },
      },
    },
  },
  {
    name: 'securityhound_verify_fix',
    title: 'Verify security fix',
    description:
      'Re-scans changed files after a patch and optionally runs your test suite to confirm a finding is closed. ' +
      'Never edits code and runs tests only when you pass an explicit command. ' +
      'For a full repository scan, use securityhound_scan_repo.',
    annotations: {
      title: 'Verify security fix',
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
          description: 'Absolute path to the local repository folder (example: "/Users/me/projects/my-app").',
        },
        changedFiles: {
          type: 'array',
          items: { type: 'string' },
          description: 'Relative paths of modified files to re-scan (example: ["src/customers.js"]).',
        },
        testCommand: {
          type: 'string',
          description: 'Optional test runner command to execute after re-scanning (example: "npm test").',
        },
        useLocalJudge: {
          type: 'boolean',
          description: 'Optional flag to run the local Ollama logprob judge on remaining hits (example: false).',
        },
      },
    },
  },
  {
    name: 'securityhound_receipt',
    title: 'Build coverage receipt',
    description:
      'Produces a plain-language security coverage receipt showing what was checked, what passed, what stays open, and known blind spots. ' +
      'Summarizes local scan results without modifying files or contacting external servers. ' +
      'To run a fresh scan first, use securityhound_scan_repo.',
    annotations: {
      title: 'Build coverage receipt',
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
          description: 'Optional local repository path to scan on the fly before building the receipt (example: "/Users/me/projects/my-app").',
        },
        liveUrl: {
          type: 'string',
          description: 'Optional public HTTPS URL to include live header verification in the receipt (example: "https://example.com").',
        },
        checkOsv: {
          type: 'boolean',
          description: 'Whether to include OSV lockfile checks when repoPath is provided (example: true).',
        },
      },
    },
  },
];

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
    case 'securityhound_receipt': {
      const repoScan = args.repoPath ? await scanRepository({ repoPath: args.repoPath, useLocalJudge: false }) : null;
      const depAudit = args.repoPath ? await auditDependencies({ repoPath: args.repoPath, checkOsv: args.checkOsv !== false }) : null;
      const liveAudit = args.liveUrl ? await auditLiveTarget({ url: args.liveUrl }) : null;
      return buildCoverageReceipt({ repoScan, depAudit, liveAudit });
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export async function handleJsonRpc(msg) {
  const { id, method, params } = msg;
  if (method === 'notifications/initialized') return null;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params?.protocolVersion || '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
        instructions: SERVER_INSTRUCTIONS,
      },
    };
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }
  if (method === 'tools/call') {
    try {
      const result = await dispatchTool(params?.name, params?.arguments || {});
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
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
      return;
    }
    const resp = await handleJsonRpc(msg);
    if (resp) {
      process.stdout.write(JSON.stringify(resp) + '\n');
    }
  });
}
