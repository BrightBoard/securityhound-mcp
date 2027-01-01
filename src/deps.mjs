import fs from 'node:fs';
import path from 'node:path';
import { fetchCisaKevCatalog, annotateAdvisoriesWithKevMap } from './threat_intel.mjs';

function parsePackageLock(filePath) {
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const pkgs = new Map();
  if (raw.packages && typeof raw.packages === 'object') {
    for (const [k, v] of Object.entries(raw.packages)) {
      if (!k || v?.dev) continue;
      const name = v.name || k.replace(/^.*node_modules\//, '');
      if (name && v.version) pkgs.set(`${name}@${v.version}`, { ecosystem: 'npm', name, version: v.version });
    }
  } else if (raw.dependencies && typeof raw.dependencies === 'object') {
    for (const [name, v] of Object.entries(raw.dependencies)) {
      if (v?.dev) continue;
      if (v?.version) pkgs.set(`${name}@${v.version}`, { ecosystem: 'npm', name, version: v.version });
    }
  }
  return [...pkgs.values()];
}

function parsePnpmLock(filePath) {
  const txt = fs.readFileSync(filePath, 'utf8');
  const pkgs = new Map();
  const inPackages = txt.split(/^packages:\s*$/m)[1] || txt;
  for (const ln of inPackages.split('\n')) {
    if (/^[a-zA-Z]/.test(ln)) break;
    // Matches `  lodash@4.17.21:`, `  '@scope/pkg@1.2.3':`, or `  /lodash@4.17.21:`
    const m = /^\s{2,4}['"]?\/?(@?[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([0-9]+\.[0-9]+\.[0-9A-Za-z._+-]+?)(?:\(|['"]?:)/.exec(ln);
    if (m) pkgs.set(`${m[1]}@${m[2]}`, { ecosystem: 'npm', name: m[1], version: m[2] });
  }
  return [...pkgs.values()];
}

function parseYarnLock(filePath) {
  const txt = fs.readFileSync(filePath, 'utf8');
  const pkgs = new Map();
  const blocks = txt.split(/\n\n+/);
  for (const b of blocks) {
    const first = b.split('\n')[0] || '';
    if (!first || first.startsWith('#') || first.startsWith('__metadata')) continue;
    const nm = /^['"]?(@?[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@(?:npm:)?/.exec(first.trim());
    const vm = /^\s+version(?:\s+|:\s*)['"]?([0-9]+\.[0-9]+\.[0-9A-Za-z._+-]+)['"]?/m.exec(b);
    if (nm && vm) pkgs.set(`${nm[1]}@${vm[1]}`, { ecosystem: 'npm', name: nm[1], version: vm[1] });
  }
  return [...pkgs.values()];
}

function parseRequirementsTxt(filePath) {
  const pkgs = [];
  for (const ln of fs.readFileSync(filePath, 'utf8').split('\n')) {
    const clean = ln.split('#')[0].trim();
    const m = /^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)/.exec(clean);
    if (m) pkgs.push({ ecosystem: 'PyPI', name: m[1], version: m[2] });
  }
  return pkgs;
}

function parseTomlPackageBlocks(filePath, ecosystem) {
  const txt = fs.readFileSync(filePath, 'utf8');
  const pkgs = new Map();
  for (const block of txt.split(/\[\[package\]\]/g).slice(1)) {
    const nm = /^\s*name\s*=\s*["']([^"']+)["']/m.exec(block);
    const vm = /^\s*version\s*=\s*["']([^"']+)["']/m.exec(block);
    if (nm && vm) pkgs.set(`${nm[1]}@${vm[1]}`, { ecosystem, name: nm[1], version: vm[1] });
  }
  return [...pkgs.values()];
}

function parseGoSum(filePath) {
  const txt = fs.readFileSync(filePath, 'utf8');
  const pkgs = new Map();
  for (const ln of txt.split('\n')) {
    const m = /^(\S+)\s+v([0-9]+\.[0-9]+\.[0-9A-Za-z._+-]+?)(?:\/go\.mod)?\s+h1:/.exec(ln.trim());
    if (m) pkgs.set(`${m[1]}@${m[2]}`, { ecosystem: 'Go', name: m[1], version: m[2] });
  }
  return [...pkgs.values()];
}

function parseComposerLock(filePath) {
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const pkgs = new Map();
  for (const p of raw.packages || []) {
    if (!p?.name || !p?.version) continue;
    const ver = String(p.version).replace(/^v/i, '');
    pkgs.set(`${p.name}@${ver}`, { ecosystem: 'Packagist', name: p.name, version: ver });
  }
  return [...pkgs.values()];
}

function parsePomXml(filePath) {
  const txt = fs.readFileSync(filePath, 'utf8');
  const pkgs = new Map();
  for (const block of txt.matchAll(/<dependency\b[^>]*>([\s\S]*?)<\/dependency>/gi)) {
    const body = block[1];
    if (/<scope>\s*test\s*<\/scope>/i.test(body)) continue;
    const g = /<groupId>\s*([^<\s]+)\s*<\/groupId>/i.exec(body)?.[1];
    const a = /<artifactId>\s*([^<\s]+)\s*<\/artifactId>/i.exec(body)?.[1];
    const v = /<version>\s*([^<\s]+)\s*<\/version>/i.exec(body)?.[1];
    if (g && a && v && !v.includes('${')) {
      const name = `${g}:${a}`;
      pkgs.set(`${name}@${v}`, { ecosystem: 'Maven', name, version: v });
    }
  }
  return [...pkgs.values()];
}

function parseGradleLockfile(filePath) {
  const txt = fs.readFileSync(filePath, 'utf8');
  const pkgs = new Map();
  for (const ln of txt.split('\n')) {
    const clean = ln.trim();
    if (!clean || clean.startsWith('#') || clean.startsWith('empty=')) continue;
    const m = /^([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+):([0-9][A-Za-z0-9._+-]*)=/.exec(clean);
    if (m) pkgs.set(`${m[1]}@${m[2]}`, { ecosystem: 'Maven', name: m[1], version: m[2] });
  }
  return [...pkgs.values()];
}

const POPULAR_PACKAGES = {
  npm: ['react', 'next', 'express', 'lodash', 'axios', 'hono', 'zod', 'stripe', 'openai', 'typescript', 'webpack', 'eslint', 'prettier', 'dotenv', 'jsonwebtoken', 'bcryptjs', 'prisma', 'drizzle-orm', 'chalk', 'commander'],
  PyPI: ['requests', 'numpy', 'pandas', 'pillow', 'fastapi', 'flask', 'django', 'torch', 'transformers', 'pydantic', 'uvicorn', 'httpx', 'aiohttp', 'pyyaml', 'cryptography', 'boto3', 'openai', 'anthropic', 'pytest', 'scipy'],
};

const KNOWN_SLOPSQUAT_PATTERNS = new Set([
  'reqeusts', 'python-dateutils', 'urllib4', 'beautifulsoup5', 'colorama-py', 'python-dotenvs',
  'openai-helper', 'huggingface-cli', 'lodash-utils', 'express-auth-jwt', 'nextjs-auth', 'crypto-js2',
]);

function editDistance1(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  // Adjacent transposition (Damerau-Levenshtein = 1, e.g. lodahs <-> lodash, axois <-> axios)
  if (a.length === b.length) {
    const diffs = [];
    for (let k = 0; k < a.length; k++) if (a[k] !== b[k]) diffs.push(k);
    if (diffs.length === 2 && diffs[1] === diffs[0] + 1 && a[diffs[0]] === b[diffs[1]] && a[diffs[1]] === b[diffs[0]]) {
      return true;
    }
  }
  let i = 0, j = 0, edits = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) { i++; j++; continue; }
    edits++;
    if (edits > 1) return false;
    if (a.length > b.length) i++;
    else if (b.length > a.length) j++;
    else { i++; j++; }
  }
  return edits + (a.length - i) + (b.length - j) === 1;
}

function checkManifestSupplyChain(root) {
  const findings = [];

  const checkPkgName = (file, eco, name) => {
    const low = name.toLowerCase();
    if (KNOWN_SLOPSQUAT_PATTERNS.has(low)) {
      findings.push({
        file, line: 1, rule: 'sh-slopsquat-suspicious-pkg', severity: 'HIGH', cwe: 'CWE-829',
        claim: `Package "${name}" (${eco}) matches a known AI-hallucinated / slopsquatting name pattern`,
        evidence: name,
        suggested_fix: `Verify "${name}" on the official ${eco} registry before installing; replace with the legitimate package.`,
      });
      return;
    }
    for (const pop of POPULAR_PACKAGES[eco] || []) {
      if (low.length >= 5 && editDistance1(low, pop)) {
        findings.push({
          file, line: 1, rule: 'sh-typosquat-suspicious-pkg', severity: 'HIGH', cwe: 'CWE-829',
          claim: `Package "${name}" (${eco}) is 1 character away from popular package "${pop}" (typosquatting / slopsquatting risk)`,
          evidence: `${name} (similar to ${pop})`,
          suggested_fix: `Confirm you did not mean "${pop}" and inspect the publisher of "${name}" before installing.`,
        });
        break;
      }
    }
  };

  const pkgJsonPath = path.join(root, 'package.json');
  if (fs.existsSync(pkgJsonPath)) {
    try {
      const pj = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
      for (const sec of ['dependencies', 'devDependencies']) {
        for (const [name, ver] of Object.entries(pj[sec] || {})) {
          checkPkgName('package.json', 'npm', name);
          if (typeof ver === 'string' && /^(\*|latest|x)$/i.test(ver.trim())) {
            findings.push({
              file: 'package.json', line: 1, rule: 'sh-unpinned-wildcard-dep', severity: 'MEDIUM', cwe: 'CWE-829',
              claim: `Dependency "${name}" uses unpinned wildcard/latest version "${ver}"`,
              evidence: `"${name}": "${ver}"`,
              suggested_fix: `Pin "${name}" to an explicit semver range and commit a lockfile.`,
            });
          }
        }
      }
      for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
        const cmd = pj?.scripts?.[hook];
        if (typeof cmd === 'string' && /(?:curl\b[^\n|]*\|\s*(?:sh|bash|zsh)|wget\b|base64\s+(?:-d|--decode)|powershell\b|node\s+-e\b[^\n]*(?:https?:|fetch\s*\(|exec|spawn|process\.env|\.ssh)|eval\s*\(|~\/\.ssh|\.aws\/credentials)/i.test(cmd)) {
          findings.push({
            file: 'package.json',
            line: 1,
            rule: 'sh-npm-suspicious-lifecycle-script',
            severity: 'HIGH',
            cwe: 'CWE-829',
            claim: `npm lifecycle script "${hook}" executes suspicious network, obfuscated, or credential-access commands`,
            evidence: `"${hook}": ${JSON.stringify(cmd.slice(0, 140))}`,
            suggested_fix: `Inspect "${hook}" immediately; remove remote execution or inline eval from install hooks and run npm with --ignore-scripts where possible.`,
          });
        }
      }
    } catch {}
  }

  const reqPath = path.join(root, 'requirements.txt');
  if (fs.existsSync(reqPath)) {
    for (const ln of fs.readFileSync(reqPath, 'utf8').split('\n')) {
      const clean = ln.split('#')[0].trim();
      const m = /^([A-Za-z0-9_.-]+)/.exec(clean);
      if (m) checkPkgName('requirements.txt', 'PyPI', m[1]);
    }
  }

  // Detect executable Python .pth loader files (late-2026 PyPI import-time supply-chain backdoor vector)
  const skipPth = new Set(['node_modules', '.git', 'dist', '.next', 'build', 'out']);
  function walkPth(dir, depth = 0) {
    if (depth > 6) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (!skipPth.has(e.name)) walkPth(path.join(dir, e.name), depth + 1);
      } else if (e.name.endsWith('.pth')) {
        const full = path.join(dir, e.name);
        const rel = path.relative(root, full).split(path.sep).join('/');
        try {
          const txt = fs.readFileSync(full, 'utf8');
          const isStdVenvHook =
            /(?:^|\/)\.?venv\/.*\/site-packages\/(?:distutils-precedence|_virtualenv|__editable__\.[^/]+)\.pth$/i.test(rel);
          const strippedDistutils = txt.replace(/__import__\s*\(\s*['"]_distutils_hack['"]\s*\)/g, '');
          const hasHighRiskPayload =
            /(?:exec\s*\(|eval\s*\(|__import__|subprocess|urllib|requests|socket|os\.system|base64|curl|https?:\/\/|~\/\.ssh|(?:['"\s\/])\.env(?:\b|\.))|os\.environ\s*\[\s*['"](?:AWS_|OPENAI_|ANTHROPIC_|STRIPE_|GH_|GITHUB_|NPM_)/i.test(strippedDistutils);
          if (isStdVenvHook && !hasHighRiskPayload) continue;
          if (/^\s*import\s+[^\n]*(?:;|exec\s*\(|eval\s*\(|__import__|subprocess|urllib|requests|os\.system|base64)/m.test(txt)) {
            findings.push({
              file: rel,
              line: 1,
              rule: 'sh-python-executable-pth',
              severity: 'HIGH',
              cwe: 'CWE-829',
              claim: 'Python .pth file contains executable import-time code (stealth persistence / supply-chain backdoor pattern)',
              evidence: txt.trim().slice(0, 140),
              suggested_fix: 'Verify whether this .pth file belongs to a trusted editable install; remove any executable import hook that runs shell, base64, or network calls.',
            });
          }
        } catch {}
      }
    }
  }
  walkPth(root);

  return findings;
}

function findExternalScriptsWithoutSri(root) {
  const findings = [];
  const skip = new Set(['node_modules', '.git', 'dist', '.next', 'build', 'out', '.venv']);
  function walk(dir) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isDirectory()) {
        if (!skip.has(e.name) && !e.name.startsWith('.')) walk(path.join(dir, e.name));
      } else if (/\.(html|htm|tsx|jsx|astro|vue|svelte)$/i.test(e.name)) {
        const full = path.join(dir, e.name);
        const txt = fs.readFileSync(full, 'utf8');
        for (const m of txt.matchAll(/<script\b([^>]*\bsrc\s*=\s*["']https?:\/\/[^"']+["'][^>]*)>/gi)) {
          const attrs = m[1];
          if (!/\bintegrity\s*=\s*["']sha(?:256|384|512)-/i.test(attrs)) {
            const line = txt.slice(0, m.index).split('\n').length;
            findings.push({
              file: path.relative(root, full).split(path.sep).join('/'),
              line,
              rule: 'sh-third-party-script-no-sri',
              severity: 'MEDIUM',
              cwe: 'CWE-829',
              claim: 'External third-party <script> loaded without Subresource Integrity (SRI) hash (Magecart/supply-chain risk)',
              evidence: m[0].slice(0, 140),
              suggested_fix: 'Self-host the script or add `integrity="sha384-..." crossorigin="anonymous"` and lock down `script-src` in CSP.',
            });
          }
        }
      }
    }
  }
  walk(root);
  return findings;
}

async function queryOsvBatch(packages) {
  if (!packages.length) return [];
  const vulns = [];
  for (let i = 0; i < packages.length; i += 500) {
    const chunk = packages.slice(i, i + 500);
    const body = {
      queries: chunk.map(p => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })),
    };
    const resp = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15_000),
    });
    if (!resp.ok) throw new Error(`OSV API HTTP ${resp.status}`);
    const data = await resp.json();
    const results = data.results || [];
    for (let j = 0; j < results.length; j++) {
      const list = results[j]?.vulns || [];
      for (const v of list) {
        vulns.push({
          package: chunk[j].name,
          version: chunk[j].version,
          ecosystem: chunk[j].ecosystem,
          advisory_id: v.id,
          modified: v.modified || null,
          reference: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
        });
      }
    }
  }
  return vulns;
}

export function isPackageTooNew(publishedIso, nowMs = Date.now(), minAgeHours = 72) {
  if (!publishedIso) return false;
  const t = Date.parse(publishedIso);
  if (!Number.isFinite(t)) return false;
  const ageHours = (nowMs - t) / 3_600_000;
  return ageHours >= 0 && ageHours < minAgeHours;
}

async function checkNpmQuarantineAge(packages, minAgeHours = 72) {
  const npmPkgs = packages.filter(p => p.ecosystem === 'npm').slice(0, 25);
  const findings = [];
  const nowMs = Date.now();
  await Promise.all(npmPkgs.map(async p => {
    try {
      const resp = await fetch(`https://registry.npmjs.org/${encodeURIComponent(p.name)}`, {
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(3_500),
      });
      if (!resp.ok) return;
      const meta = await resp.json();
      const pub = meta?.time?.[p.version];
      if (isPackageTooNew(pub, nowMs, minAgeHours)) {
        const hrs = Math.max(0, Math.round((nowMs - Date.parse(pub)) / 3_600_000));
        findings.push({
          file: 'package-lock.json',
          line: 1,
          rule: 'sh-npm-quarantine-under-72h',
          severity: 'MEDIUM',
          cwe: 'CWE-829',
          claim: `npm package "${p.name}@${p.version}" was published only ${hrs}h ago (< ${minAgeHours}h supply-chain quarantine window)`,
          evidence: `${p.name}@${p.version} published ${pub}`,
          suggested_fix: `Hold updates to "${p.name}@${p.version}" for ${minAgeHours} hours or manually inspect the npm tarball diff and publisher provenance before deploying.`,
        });
      }
    } catch {}
  }));
  return findings;
}

export async function auditDependencies({ repoPath, checkOsv = true, checkQuarantineAge = false }) {
  const root = path.resolve(repoPath);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Repository path does not exist: ${root}`);
  }
  const lockfiles = [];
  const pkgMap = new Map();
  const addPkgs = list => {
    for (const p of list) pkgMap.set(`${p.ecosystem}:${p.name}@${p.version}`, p);
  };

  const parsers = [
    ['package-lock.json', parsePackageLock],
    ['pnpm-lock.yaml', parsePnpmLock],
    ['yarn.lock', parseYarnLock],
    ['requirements.txt', parseRequirementsTxt],
    ['uv.lock', fp => parseTomlPackageBlocks(fp, 'PyPI')],
    ['poetry.lock', fp => parseTomlPackageBlocks(fp, 'PyPI')],
    ['go.sum', parseGoSum],
    ['Cargo.lock', fp => parseTomlPackageBlocks(fp, 'crates.io')],
    ['composer.lock', parseComposerLock],
    ['pom.xml', parsePomXml],
    ['gradle.lockfile', parseGradleLockfile],
  ];
  for (const [fname, parser] of parsers) {
    const fp = path.join(root, fname);
    if (fs.existsSync(fp)) {
      lockfiles.push(fname);
      try { addPkgs(parser(fp)); } catch {}
    }
  }
  const packages = [...pkgMap.values()];

  let osvStatus = checkOsv ? 'checked' : 'skipped';
  let advisories = [];
  let kevMatches = 0;
  if (checkOsv && packages.length) {
    try {
      advisories = await queryOsvBatch(packages);
      if (advisories.length) {
        const kevMap = await fetchCisaKevCatalog();
        const ann = annotateAdvisoriesWithKevMap(advisories, kevMap);
        advisories = ann.advisories;
        kevMatches = ann.kev_matches;
      }
    } catch (err) {
      osvStatus = `error (${err.message})`;
    }
  }

  const sriFindings = findExternalScriptsWithoutSri(root);
  const supplyChainFindings = checkManifestSupplyChain(root);
  if (checkQuarantineAge && packages.length) {
    const ageFindings = await checkNpmQuarantineAge(packages);
    supplyChainFindings.push(...ageFindings);
  }

  return {
    repo: path.basename(root),
    lockfiles_checked: lockfiles,
    production_packages_checked: packages.length,
    osv_status: osvStatus,
    vulnerable_packages: advisories.length,
    cisa_kev_actively_exploited: kevMatches,
    advisories,
    third_party_scripts_without_sri: sriFindings.length,
    sri_findings: sriFindings,
    supply_chain_findings: supplyChainFindings,
    blind_spots: [
      ...(lockfiles.length === 0 ? ['No supported lockfile found at repo root (checked package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt, uv.lock, poetry.lock, go.sum, Cargo.lock, composer.lock, pom.xml, gradle.lockfile).'] : []),
      'OSV checks pinned versions in lockfiles; transitive runtime scripts loaded dynamically via tag managers require browser inspection.',
    ],
  };
}
