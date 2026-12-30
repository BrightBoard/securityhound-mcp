import fs from 'node:fs';
import path from 'node:path';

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

function parseRequirementsTxt(filePath) {
  const pkgs = [];
  for (const ln of fs.readFileSync(filePath, 'utf8').split('\n')) {
    const clean = ln.split('#')[0].trim();
    const m = /^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)/.exec(clean);
    if (m) pkgs.push({ ecosystem: 'PyPI', name: m[1], version: m[2] });
  }
  return pkgs;
}

function findExternalScriptsWithoutSri(root) {
  const findings = [];
  const skip = new Set(['node_modules', '.git', 'dist', '.next', 'build', '.venv']);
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
  // OSV.dev batch API accepts up to 1000 queries per request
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

export async function auditDependencies({ repoPath, checkOsv = true }) {
  const root = path.resolve(repoPath);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Repository path does not exist: ${root}`);
  }
  const lockfiles = [];
  const packages = [];

  const pkgLock = path.join(root, 'package-lock.json');
  if (fs.existsSync(pkgLock)) {
    lockfiles.push('package-lock.json');
    packages.push(...parsePackageLock(pkgLock));
  }
  const reqTxt = path.join(root, 'requirements.txt');
  if (fs.existsSync(reqTxt)) {
    lockfiles.push('requirements.txt');
    packages.push(...parseRequirementsTxt(reqTxt));
  }

  let osvStatus = checkOsv ? 'checked' : 'skipped';
  let advisories = [];
  if (checkOsv && packages.length) {
    try {
      advisories = await queryOsvBatch(packages);
    } catch (err) {
      osvStatus = `error (${err.message})`;
    }
  }

  const sriFindings = findExternalScriptsWithoutSri(root);

  return {
    repo: path.basename(root),
    lockfiles_checked: lockfiles,
    production_packages_checked: packages.length,
    osv_status: osvStatus,
    vulnerable_packages: advisories.length,
    advisories,
    third_party_scripts_without_sri: sriFindings.length,
    sri_findings: sriFindings,
    blind_spots: [
      ...(lockfiles.length === 0 ? ['No package-lock.json or requirements.txt found at repo root (pnpm-lock.yaml/yarn.lock/poetry.lock not parsed in v0.1).'] : []),
      'OSV checks pinned versions in lockfiles; transitive runtime scripts loaded dynamically via tag managers require browser inspection.',
    ],
  };
}
