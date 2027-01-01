import fs from 'node:fs';
import path from 'node:path';
import { scanRepository } from './scanner.mjs';
import { auditDependencies } from './deps.mjs';
import { auditLiveTarget } from './live.mjs';
import { auditMcpConfigs } from './mcp_audit.mjs';
import { auditWorkstation } from './workstation.mjs';
import { auditAttackSurface } from './attack_surface.mjs';
import { pinMcpConfigs, manageAgentGuard } from './pin_and_guard.mjs';
import { checkPackageBeforeInstall } from './check_pkg.mjs';
import { verifyExploitSurface } from './active_verify.mjs';
import { auditCloudPosture } from './cloud_audit.mjs';
import { buildCoverageReceipt } from './receipt.mjs';

const HELP = `Security Hound — Local-first security verification (works with or without AI/MCP)

Usage:
  securityhound scan [dir] [--json] [--fail-on critical|high|none]
  securityhound deps [dir] [--offline] [--json]
  securityhound check-pkg <npm|pypi> <package> [--offline] [--json]
  securityhound live <https-url> [--json]
  securityhound verify <url> [--i-own-this-target] [--auth-path /api/me] [--json]
  securityhound cloud [dir] [--providers github,cloudflare,aws,supabase] [--json]
  securityhound graph [dir] [--url <https-url>] [--cloud] [--offline] [--json]
  securityhound ci-init [dir] [--json]   Install GitHub Actions PR gate + daily 24/7 watch
  securityhound ai-tools [--json]
  securityhound pin [dir] [--verify] [--json]
  securityhound guard <install|status|uninstall> [--dir path] [--json]
  securityhound workstation [--json] [--fail-on critical|high|none]
  securityhound accounts [--domains a.com,b.com] [--cli-checks] [--json]
  securityhound report [dir] [--url <https-url>] [--offline] [--out report.html] [--json]
  securityhound mcp               Start stdio MCP server (also default when run with no args)
  securityhound --help            Show this help

Zero source code leaves your machine by default.
`;

function parseFlags(argv) {
  const pos = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      pos.push(a);
    }
  }
  return { pos, flags };
}

function severityRank(sev) {
  const s = String(sev || '').toUpperCase();
  if (s === 'CRITICAL') return 4;
  if (s === 'HIGH') return 3;
  if (s === 'MEDIUM') return 2;
  if (s === 'LOW') return 1;
  return 0;
}

function shouldFail(findings, failOn) {
  const mode = String(failOn || 'high').toLowerCase();
  if (mode === 'none') return false;
  const minRank = mode === 'critical' ? 4 : mode === 'medium' ? 2 : 3;
  return (findings || []).some((f) => severityRank(f.severity) >= minRank);
}

function formatSummary(summary, res = {}) {
  if (typeof summary === 'string') return summary;
  if (!summary || typeof summary !== 'object') return 'Scan complete.';
  const parts = [];
  if (summary.files_scanned !== undefined) parts.push(`${summary.files_scanned} files scanned`);
  if (summary.active_findings !== undefined) parts.push(`${summary.active_findings} active findings`);
  if (summary.packages_audited !== undefined) parts.push(`${summary.packages_audited} packages audited`);
  if (summary.vulnerable_packages !== undefined) parts.push(`${summary.vulnerable_packages} vulnerable`);
  if (summary.verdict) parts.unshift(`Verdict: ${summary.verdict}`);
  if (res.elapsed_ms !== undefined) parts.push(`${res.elapsed_ms} ms`);
  return parts.length ? parts.join(' · ') : JSON.stringify(summary);
}

function printHumanSummary(title, summary, findings = [], res = {}) {
  console.log(`\nSecurity Hound · ${title}`);
  console.log(formatSummary(summary, res));
  if (findings.length) {
    console.log('');
    for (const f of findings.slice(0, 25)) {
      const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : (f.package || f.target || 'config');
      console.log(`  [${String(f.severity || 'INFO').toUpperCase()}] ${f.rule || f.id || 'finding'} — ${loc}`);
      if (f.claim || f.message) console.log(`    ${f.claim || f.message}`);
      if (f.fix) console.log(`    Fix: ${f.fix}`);
    }
    if (findings.length > 25) {
      console.log(`  ... and ${findings.length - 25} more findings (use --json for full output).`);
    }
  }
  console.log('');
}

export async function runCli(argv) {
  const cmd = argv[0];
  if (!cmd || cmd === 'mcp') return { mode: 'mcp', exitCode: 0 };
  if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
    console.log(HELP);
    return { mode: 'cli', exitCode: 0 };
  }

  const { pos, flags } = parseFlags(argv.slice(1));
  const asJson = Boolean(flags.json);
  const checkOsv = !Boolean(flags.offline);

  if (cmd === 'scan') {
    const repoPath = path.resolve(pos[0] || '.');
    const res = await scanRepository({ repoPath, useLocalJudge: false });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary(`Code scan (${repoPath})`, res.summary, res.findings, res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings, flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'deps') {
    const repoPath = path.resolve(pos[0] || '.');
    const res = await auditDependencies({ repoPath, checkOsv });
    const findings = [...(res.vulnerabilities || []), ...(res.findings || [])];
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary(`Dependency audit (${repoPath})`, res.summary, findings, res);
    }
    return { mode: 'cli', exitCode: shouldFail(findings, flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'live') {
    const targetUrl = pos[0];
    if (!targetUrl) {
      console.error('Error: securityhound live <https-url> requires a URL.');
      return { mode: 'cli', exitCode: 2 };
    }
    const res = await auditLiveTarget({ url: targetUrl });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary(`Live URL check (${targetUrl})`, res.summary, res.findings || [], res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'ai-tools') {
    const res = auditMcpConfigs({ extraPaths: pos });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary('AI tool & permission audit', res.summary, res.findings || [], res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'workstation') {
    const res = auditWorkstation({ checkNetwork: !flags['no-network'], checkOsPosture: !flags['no-os'] });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary(`Workstation crown-jewels audit (${res.platform})`, res.summary, res.findings || [], res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'accounts') {
    const domains = typeof flags.domains === 'string'
      ? flags.domains.split(',').map(s => s.trim()).filter(Boolean)
      : pos;
    const res = auditAttackSurface({ observedDomains: domains, runLocalCliChecks: Boolean(flags['cli-checks']) });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary('Account attack-surface & 2FA map', res.summary, res.findings || [], res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'pin') {
    const repoPath = path.resolve(pos[0] || '.');
    const res = pinMcpConfigs({ repoPath, verifyOnly: Boolean(flags.verify) });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary(`MCP & skill pin (${res.mode})`, `Verdict: ${res.verdict}`, res.findings || [], res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'guard') {
    const action = pos[0] || 'status';
    const res = manageAgentGuard({ action, targetDir: flags.dir ? String(flags.dir) : null });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`\nSecurity Hound · Local PreToolUse Guard (${res.action})\nInstalled: ${res.installed} · Hook: ${res.hook_script}\n`);
    }
    return { mode: 'cli', exitCode: 0, result: res };
  }

  if (cmd === 'check-pkg') {
    const ecosystem = pos[1] ? pos[0] : 'npm';
    const packageName = pos[1] || pos[0];
    if (!packageName) {
      console.error('Error: securityhound check-pkg [npm|pypi] <package> requires a package name.');
      return { mode: 'cli', exitCode: 2 };
    }
    const res = await checkPackageBeforeInstall({ ecosystem, packageName, offline: Boolean(flags.offline) });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary(`Pre-install package check (${res.ecosystem}:${res.package})`, `Verdict: ${res.verdict} · ${res.elapsed_ms} ms`, res.findings || [], res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'verify') {
    const baseUrl = pos[0];
    if (!baseUrl) {
      console.error('Error: securityhound verify <url> [--i-own-this-target] requires a URL.');
      return { mode: 'cli', exitCode: 2 };
    }
    const res = await verifyExploitSurface({
      baseUrl,
      authorized: Boolean(flags['i-own-this-target'] || flags.authorized),
      authPath: typeof flags['auth-path'] === 'string' ? flags['auth-path'] : null,
    });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary(`Safe proof-of-exploit check (${res.target})`, res.summary, res.findings || [], res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'cloud') {
    const repoPath = pos[0] ? path.resolve(pos[0]) : null;
    const providers = typeof flags.providers === 'string'
      ? flags.providers.split(',').map(s => s.trim()).filter(Boolean)
      : ['github', 'cloudflare', 'aws', 'supabase'];
    const res = await auditCloudPosture({ providers, repoPath });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary('Read-only cloud posture audit', `Verdict: ${res.verdict} · ${res.summary.providers_audited} provider(s) · ${res.summary.checks_completed} checks · ${res.elapsed_ms} ms`, res.findings || [], res);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'ci-init') {
    const repoPath = path.resolve(pos[0] || '.');
    const wfDir = path.join(repoPath, '.github', 'workflows');
    const wfPath = path.join(wfDir, 'securityhound-watch.yml');
    fs.mkdirSync(wfDir, { recursive: true });
    const yml = [
      'name: Security Hound Continuous Watch',
      'on:',
      '  pull_request:',
      '  push:',
      '    branches: [main]',
      '  schedule:',
      '    - cron: "0 6 * * *"',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  securityhound:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2',
      '      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0',
      '        with:',
      '          node-version: 22',
      '      - name: Run Security Hound code + IaC + supply-chain gate',
      '        run: npx -y github:BrightBoard/securityhound-mcp scan . --fail-on high',
      '      - name: Run Security Hound Attack-Path Graph',
      '        run: npx -y github:BrightBoard/securityhound-mcp graph . --offline --fail-on high',
      '',
    ].join('\n');
    fs.writeFileSync(wfPath, yml, 'utf8');
    const res = { ok: true, workflow: wfPath };
    if (asJson) console.log(JSON.stringify(res, null, 2));
    else console.log(`\nSecurity Hound · Installed PR gate + daily 24/7 watch at ${wfPath}\n`);
    return { mode: 'cli', exitCode: 0, result: res };
  }

  if (cmd === 'graph') {
    const repoPath = path.resolve(pos[0] || '.');
    const repoScan = await scanRepository({ repoPath, useLocalJudge: false });
    const depAudit = await auditDependencies({ repoPath, checkOsv });
    const mcpAudit = auditMcpConfigs({ repoPath, includeUserHarnesses: false });
    const liveAudit = flags.url ? await auditLiveTarget({ url: String(flags.url) }) : null;
    const cloudAudit = flags.cloud ? await auditCloudPosture({ providers: ['github', 'cloudflare', 'aws', 'supabase'], repoPath }) : null;
    const res = buildCoverageReceipt({ repoScan, depAudit, liveAudit, mcpAudit, cloudAudit });
    if (asJson) {
      console.log(JSON.stringify({
        repo: repoScan.repo,
        verdict: res.verdict,
        attack_vector_score: res.attack_vector_score,
        attack_paths: res.attack_paths,
        counts: res.counts,
        attestation_sha256: res.attestation_sha256,
      }, null, 2));
    } else {
      console.log(`\nSecurity Hound · Code-to-Live Attack Graph (${repoScan.repo})`);
      console.log(`Attack Vector Exposure: ${res.attack_vector_score.exposed_pct}% (Grade ${res.attack_vector_score.grade} · Hardened ${res.attack_vector_score.hardened_pct}% · Target 0.0%)`);
      console.log(`Verdict: ${res.verdict} · High: ${res.counts.HIGH} · Medium: ${res.counts.MEDIUM} · Low: ${res.counts.LOW} · SHA-256: ${res.attestation_sha256}`);
      if (res.attack_paths.length) {
        console.log('\nPrioritized Attack Paths:');
        for (const p of res.attack_paths) {
          console.log(`  [${p.severity} · ${p.reachability}] ${p.title}`);
          console.log(`    Chain: ${p.chain.join(' -> ')}`);
        }
      } else {
        console.log('\n  0 reachable attack paths found across checked surfaces.\n');
      }
    }
    return { mode: 'cli', exitCode: res.counts.HIGH > 0 && flags['fail-on'] !== 'none' ? 1 : 0, result: res };
  }

  if (cmd === 'report') {
    const repoPath = path.resolve(pos[0] || '.');
    const repoScan = await scanRepository({ repoPath, useLocalJudge: false });
    const depAudit = await auditDependencies({ repoPath, checkOsv });
    const liveAudit = flags.url ? await auditLiveTarget({ url: String(flags.url) }) : null;
    const res = buildCoverageReceipt({ repoScan, depAudit, liveAudit });
    if (flags.out) {
      const outPath = path.resolve(String(flags.out));
      fs.writeFileSync(outPath, res.executive_report_html || '', 'utf8');
      if (!asJson) {
        console.log(`\nSecurity Hound · Executive coverage report saved to ${outPath}`);
        console.log(`Verdict: ${res.verdict} · High: ${res.counts?.HIGH ?? 0} · Medium: ${res.counts?.MEDIUM ?? 0} · Low: ${res.counts?.LOW ?? 0} · SHA-256: ${res.attestation_sha256}`);
        console.log('Open the HTML file in any browser and choose Print -> Save as PDF.\n');
      }
    }
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!flags.out) {
      console.log(`\nSecurity Hound · Coverage receipt (${repoPath})`);
      console.log(`Verdict: ${res.verdict} · High: ${res.counts?.HIGH ?? 0} · Medium: ${res.counts?.MEDIUM ?? 0} · Low: ${res.counts?.LOW ?? 0} · SHA-256: ${res.attestation_sha256}\n`);
    }
    return { mode: 'cli', exitCode: 0, result: res };
  }

  console.error(`Unknown command: ${cmd}\n\n${HELP}`);
  return { mode: 'cli', exitCode: 2 };
}
