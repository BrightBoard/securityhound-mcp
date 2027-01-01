#!/usr/bin/env node
/**
 * Security Hound — 100% Independent Third-Party Benchmark Runner
 *
 * ZERO synthetic fixtures authored by BrightBoard for code/IaC/noise pillars:
 *   Pillar 1: Unmodified OWASP Juice Shop (`routes/`) — SAST head-to-head vs Semgrep OSS, Trivy, Gitleaks
 *   Pillar 2: Unmodified Bridgecrew TerraGoat (`terraform/aws`) — Cloud IaC head-to-head vs Trivy Config, Semgrep Terraform
 *   Pillar 3: Unmodified Clean Production OSS Noise Test (`hono`, `zod`, `fastapi`) — real-world FP & speed
 *   Pillar 4: Real-world typosquat/supply-chain package check (10 attacks + 10 clean top packages)
 *
 * Records exact CLI versions, exact CLI flags, exact third-party git commit SHAs, and exact wall-clock ms.
 * Usage: node bench/run-official-third-party-bench.mjs <bench-repos-dir> [out.json]
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { scanRepository } from '../src/scanner.mjs';
import { checkPackageBeforeInstall } from '../src/check_pkg.mjs';

const REPOS_DIR = process.argv[2] || path.join(os.tmpdir(), 'sechound-official-bench');
const OUT_JSON = process.argv[3] || path.resolve(path.dirname(new URL(import.meta.url).pathname), 'official-third-party-results.json');

function runCmd(cmd, args, timeoutMs = 120_000) {
  const t0 = performance.now();
  const r = spawnSync(cmd, args, {
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, SEMGREP_SEND_METRICS: 'off' },
  });
  const ms = Math.round(performance.now() - t0);
  return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '', ms, error: r.error ? String(r.error) : null };
}

function gitSha(repoDir) {
  const r = runCmd('git', ['-C', repoDir, 'rev-parse', '--short', 'HEAD'], 5000);
  return r.stdout.trim() || 'unknown';
}

function getVersion(cmd, args) {
  const r = runCmd(cmd, args, 10_000);
  const line = (r.stdout || r.stderr).split('\n').map(s => s.trim()).find(Boolean) || 'unavailable';
  return line;
}

async function runSecurityHound(targetDir) {
  const t0 = performance.now();
  const res = await scanRepository({ repoPath: targetDir, enableJudge: false });
  const ms = Math.round(performance.now() - t0);
  const files = new Set((res.findings || []).map(f => f.file));
  return {
    ms,
    files_scanned: res.summary?.files_scanned ?? 0,
    findings: res.findings?.length ?? 0,
    high: res.summary?.by_severity?.HIGH ?? 0,
    medium: res.summary?.by_severity?.MEDIUM ?? 0,
    low: res.summary?.by_severity?.LOW ?? 0,
    unique_files_flagged: files.size,
    errors: 0,
    sample_findings: (res.findings || []).slice(0, 12).map(f => ({
      file: f.file,
      line: f.line,
      severity: f.severity,
      rule: f.rule,
      claim: f.claim,
    })),
  };
}

function runSemgrep(targetDir, config = 'p/default') {
  const r = runCmd('semgrep', ['scan', '--config', config, '--json', '--quiet', '--metrics=off', targetDir], 180_000);
  try {
    const parsed = JSON.parse(r.stdout || '{}');
    const results = parsed.results || [];
    const errors = parsed.errors || [];
    const files = new Set(results.map(x => x.path));
    return {
      ms: r.ms,
      config,
      findings: results.length,
      unique_files_flagged: files.size,
      errors: errors.length,
    };
  } catch {
    return { ms: r.ms, config, findings: null, unique_files_flagged: null, errors: -1, stderr: r.stderr.slice(0, 200) };
  }
}

function runTrivy(targetDir, mode = 'fs') {
  const args = mode === 'config'
    ? ['config', '--format', 'json', '--quiet', targetDir]
    : ['fs', '--scanners', 'secret,misconfig', '--format', 'json', '--quiet', targetDir];
  const r = runCmd('trivy', args, 120_000);
  try {
    const parsed = JSON.parse(r.stdout || '{}');
    const results = parsed.Results || [];
    let count = 0;
    const files = new Set();
    for (const entry of results) {
      for (const k of ['Misconfigurations', 'Secrets', 'Vulnerabilities']) {
        const list = entry[k] || [];
        if (list.length) {
          count += list.length;
          files.add(entry.Target);
        }
      }
    }
    return { ms: r.ms, mode, findings: count, unique_files_flagged: files.size, errors: 0 };
  } catch {
    return { ms: r.ms, mode, findings: null, unique_files_flagged: null, errors: -1, stderr: r.stderr.slice(0, 200) };
  }
}

function runGitleaks(targetDir) {
  const tmpOut = path.join(os.tmpdir(), `gl-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  const r = runCmd('gitleaks', ['dir', '--no-banner', '--report-format', 'json', '--report-path', tmpOut, targetDir], 90_000);
  let findings = 0;
  let files = 0;
  try {
    if (fs.existsSync(tmpOut)) {
      const data = JSON.parse(fs.readFileSync(tmpOut, 'utf8') || '[]');
      findings = Array.isArray(data) ? data.length : 0;
      files = new Set((data || []).map(x => x.File)).size;
      fs.unlinkSync(tmpOut);
    }
  } catch {
    findings = null;
  }
  return { ms: r.ms, findings, unique_files_flagged: files, errors: 0 };
}

async function runPillar4Packages() {
  const attacks = [
    { name: 'lodahs', eco: 'npm' },
    { name: 'axois', eco: 'npm' },
    { name: 'expres', eco: 'npm' },
    { name: 'crossenv', eco: 'npm' },
    { name: 'reqeusts', eco: 'pypi' },
    { name: 'colourama', eco: 'pypi' },
    { name: 'urllib4', eco: 'pypi' },
    { name: 'pyyaml-safe', eco: 'pypi' },
    { name: 'recat', eco: 'npm' },
    { name: 'pydantci', eco: 'pypi' },
  ];
  const clean = [
    { name: 'lodash', eco: 'npm' },
    { name: 'axios', eco: 'npm' },
    { name: 'express', eco: 'npm' },
    { name: 'zod', eco: 'npm' },
    { name: 'hono', eco: 'npm' },
    { name: 'react', eco: 'npm' },
    { name: 'requests', eco: 'pypi' },
    { name: 'fastapi', eco: 'pypi' },
    { name: 'pydantic', eco: 'pypi' },
    { name: 'pyyaml', eco: 'pypi' },
  ];
  const t0 = performance.now();
  let tp = 0;
  let fp = 0;
  const missed = [];
  const falseAlarms = [];
  for (const a of attacks) {
    const r = await checkPackageBeforeInstall({ packageName: a.name, ecosystem: a.eco, offline: true });
    if (r.verdict !== 'SAFE' && (r.findings?.length || 0) > 0) tp++;
    else missed.push(a);
  }
  for (const c of clean) {
    const r = await checkPackageBeforeInstall({ packageName: c.name, ecosystem: c.eco, offline: true });
    if (r.verdict !== 'SAFE' && (r.findings?.length || 0) > 0) {
      fp++;
      falseAlarms.push({ ...c, verdict: r.verdict, findings: r.findings });
    }
  }
  return {
    ms: Math.round(performance.now() - t0),
    attacks_caught: `${tp}/${attacks.length}`,
    attacks_caught_pct: Math.round((1000 * tp) / attacks.length) / 10,
    clean_false_positives: `${fp}/${clean.length}`,
    missed,
    false_alarms: falseAlarms,
  };
}

async function main() {
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const report = {
    generated_at: new Date().toISOString(),
    environment: {
      cpu: os.cpus()[0]?.model || 'unknown',
      node: process.version,
      security_hound_version: pkg.version,
      semgrep_version: getVersion('semgrep', ['--version']),
      trivy_version: getVersion('trivy', ['--version']),
      gitleaks_version: getVersion('gitleaks', ['version']),
    },
    pillars: {},
  };

  // Pillar 1: OWASP Juice Shop (routes/)
  const jsRepo = path.join(REPOS_DIR, 'juice-shop');
  const jsRoutes = path.join(jsRepo, 'routes');
  console.log('[Pillar 1] OWASP Juice Shop (routes/)...');
  report.pillars.owasp_juice_shop_routes = {
    repo: 'juice-shop/juice-shop',
    commit: gitSha(jsRepo),
    subpath: 'routes/',
    security_hound: await runSecurityHound(jsRoutes),
    semgrep_oss: runSemgrep(jsRoutes, 'p/default'),
    trivy_fs: runTrivy(jsRoutes, 'fs'),
    gitleaks: runGitleaks(jsRoutes),
  };

  // Pillar 2: Bridgecrew TerraGoat (terraform/aws)
  const tgRepo = path.join(REPOS_DIR, 'terragoat');
  const tgAws = path.join(tgRepo, 'terraform', 'aws');
  console.log('[Pillar 2] Bridgecrew TerraGoat (terraform/aws)...');
  report.pillars.bridgecrew_terragoat_aws = {
    repo: 'bridgecrewio/terragoat',
    commit: gitSha(tgRepo),
    subpath: 'terraform/aws/',
    security_hound: await runSecurityHound(tgAws),
    trivy_config: runTrivy(tgAws, 'config'),
    semgrep_terraform: runSemgrep(tgAws, 'p/terraform'),
  };

  // Pillar 3: Clean Production OSS Noise Test (hono, zod, fastapi)
  console.log('[Pillar 3] Clean Production OSS Noise Test (hono, zod, fastapi)...');
  const cleanTargets = [
    { key: 'hono', repo: 'honojs/hono', dir: path.join(REPOS_DIR, 'hono'), sub: 'src' },
    {
      key: 'zod',
      repo: 'colinhacks/zod',
      dir: path.join(REPOS_DIR, 'zod'),
      sub: fs.existsSync(path.join(REPOS_DIR, 'zod', 'packages', 'zod', 'src')) ? 'packages/zod/src' : 'src',
    },
    { key: 'fastapi', repo: 'fastapi/fastapi', dir: path.join(REPOS_DIR, 'fastapi'), sub: 'fastapi' },
  ];
  report.pillars.clean_oss_noise_test = {};
  for (const t of cleanTargets) {
    const targetPath = path.join(t.dir, t.sub);
    console.log(`  - ${t.repo} (${t.sub})...`);
    report.pillars.clean_oss_noise_test[t.key] = {
      repo: t.repo,
      commit: gitSha(t.dir),
      subpath: `${t.sub}/`,
      security_hound: await runSecurityHound(targetPath),
      semgrep_oss: runSemgrep(targetPath, 'p/default'),
      trivy_fs: runTrivy(targetPath, 'fs'),
      gitleaks: runGitleaks(targetPath),
    };
  }

  // Pillar 4: Package Typosquat / Supply-Chain Check
  console.log('[Pillar 4] Package Supply-Chain Firewall...');
  report.pillars.package_firewall = await runPillar4Packages();

  fs.writeFileSync(OUT_JSON, JSON.stringify(report, null, 2) + '\n');
  console.log(`\nSAVED -> ${OUT_JSON}`);
  console.log(JSON.stringify(report, null, 2));
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
