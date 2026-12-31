import fs from 'node:fs';
import path from 'node:path';
import { scanRepository } from './scanner.mjs';
import { auditDependencies } from './deps.mjs';
import { auditLiveTarget } from './live.mjs';
import { auditMcpConfigs } from './mcp_audit.mjs';
import { buildCoverageReceipt } from './receipt.mjs';

const HELP = `Security Hound — Local-first security verification (works with or without AI/MCP)

Usage:
  securityhound scan [dir] [--json] [--fail-on critical|high|none]
  securityhound deps [dir] [--offline] [--json]
  securityhound live <https-url> [--json]
  securityhound ai-tools [--json]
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

function printHumanSummary(title, summary, findings = []) {
  console.log(`\nSecurity Hound · ${title}`);
  console.log(`${summary}`);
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
      printHumanSummary(`Code scan (${repoPath})`, res.summary, res.findings);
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
      printHumanSummary(`Dependency audit (${repoPath})`, res.summary, findings);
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
      printHumanSummary(`Live URL check (${targetUrl})`, res.summary, res.findings || []);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'ai-tools') {
    const res = auditMcpConfigs({ extraPaths: pos });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printHumanSummary('AI tool & permission audit', res.summary, res.findings || []);
    }
    return { mode: 'cli', exitCode: shouldFail(res.findings || [], flags['fail-on']) ? 1 : 0, result: res };
  }

  if (cmd === 'report') {
    const repoPath = path.resolve(pos[0] || '.');
    const res = await buildCoverageReceipt({
      repoPath,
      liveUrl: flags.url || null,
      checkOsv,
      includeExecutiveHtml: true,
    });
    if (flags.out) {
      const outPath = path.resolve(String(flags.out));
      fs.writeFileSync(outPath, res.executive_report_html || '', 'utf8');
      if (!asJson) {
        console.log(`\nSecurity Hound · Coverage report saved to ${outPath}`);
        console.log(res.summary);
        console.log('Open the HTML file in any browser and choose Print -> Save as PDF.\n');
      }
    }
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!flags.out) {
      printHumanSummary(`Coverage receipt (${repoPath})`, res.summary, []);
    }
    return { mode: 'cli', exitCode: 0, result: res };
  }

  console.error(`Unknown command: ${cmd}\n\n${HELP}`);
  return { mode: 'cli', exitCode: 2 };
}
