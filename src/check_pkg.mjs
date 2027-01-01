/**
 * Pre-Install Package Firewall (borrowed from Socket.dev — runs BEFORE `npm install` or `pip install`).
 * Detects typosquatting (edit distance 1 vs top packages), slopsquatting (404), <7-day quarantine age,
 * and suspicious npm lifecycle scripts (postinstall/preinstall exfil) without running untrusted code.
 */
const TOP_NPM = [
  'react', 'react-dom', 'next', 'express', 'lodash', 'axios', 'typescript', 'vite', 'webpack',
  'eslint', 'prettier', 'zod', 'prisma', 'drizzle-orm', 'openai', 'anthropic', 'stripe', 'supabase',
  'playwright', 'vitest', 'jest', 'tailwindcss', 'dotenv', 'chalk', 'commander', 'yargs', 'semver',
  'jsonwebtoken', 'bcrypt', 'bcryptjs', 'cors', 'helmet', 'wrangler', 'hono', 'fastify', 'koa',
  'cross-env', 'event-stream', 'node-fetch', 'moment', 'uuid', 'esbuild', 'next-auth', 'lucide-react',
];

const TOP_PYPI = [
  'requests', 'numpy', 'pandas', 'scipy', 'torch', 'transformers', 'fastapi', 'uvicorn', 'flask',
  'django', 'pydantic', 'sqlalchemy', 'pytest', 'boto3', 'openai', 'anthropic', 'httpx', 'aiohttp',
  'pillow', 'cryptography', 'pyyaml', 'click', 'typer', 'rich', 'scikit-learn', 'celery', 'redis',
  'colorama', 'urllib3', 'beautifulsoup4', 'certifi', 'setuptools', 'jinja2', 'werkzeug', 'tqdm',
];

const TRUST_BAIT_SUFFIX_RE = /-(?:safe|fix|secure|official|pro|dev|plus|patched|clean|v[2-9])$/i;

const SUSPICIOUS_SCRIPT_RE = /\b(?:curl|wget|powershell|bash\s+-c|sh\s+-c|base64|eval\(|child_process|NPM_TOKEN|AWS_SECRET|GITHUB_TOKEN|\.ssh|\/etc\/passwd)\b/i;

function levenshtein(a, b) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 2) return 3;
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
      // Optimal string alignment (Damerau-Levenshtein): adjacent character swap = distance 1 (e.g. lodahs <-> lodash)
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

export function findTyposquatTarget(ecosystem, pkgName) {
  const clean = String(pkgName || '').toLowerCase().replace(/^@[^/]+\//, '');
  const list = ecosystem === 'pypi' ? TOP_PYPI : TOP_NPM;
  if (list.includes(clean)) return null;
  const compact = clean.replace(/[-_.]/g, '');
  const strippedBait = clean.replace(TRUST_BAIT_SUFFIX_RE, '');
  for (const popular of list) {
    if (popular.length < 4) continue;
    if (levenshtein(clean, popular) === 1) return popular;
    if (compact === popular.replace(/[-_.]/g, '')) return popular;
    if (strippedBait !== clean && strippedBait === popular) return popular;
  }
  return null;
}

export async function checkPackageBeforeInstall({
  ecosystem = 'npm',
  packageName,
  offline = false,
  quarantineDays = 7,
} = {}) {
  const t0 = Date.now();
  const eco = String(ecosystem || 'npm').toLowerCase() === 'pypi' ? 'pypi' : 'npm';
  const name = String(packageName || '').trim();
  if (!name || !/^[@a-zA-Z0-9._/-]{1,128}$/.test(name)) {
    throw new Error('Invalid package name.');
  }

  const findings = [];
  const typoTarget = findTyposquatTarget(eco, name);
  if (typoTarget) {
    findings.push({
      severity: 'HIGH',
      rule: 'sh-pkg-typosquat-suspect',
      target: `${eco}:${name}`,
      cwe: 'CWE-829',
      claim: `Package "${name}" is 1 edit away from popular ${eco} package "${typoTarget}" (possible typosquatting or AI slopsquatting)`,
      fix: `Double-check spelling — did you mean "${typoTarget}"? Verify publisher identity before installing.`,
    });
  }

  let registryMeta = null;
  if (!offline) {
    try {
      const url = eco === 'npm'
        ? `https://registry.npmjs.org/${encodeURIComponent(name)}`
        : `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
      const res = await fetch(url, { signal: AbortSignal.timeout(7_000), redirect: 'error' });
      if (res.status === 404) {
        findings.push({
          severity: 'CRITICAL',
          rule: 'sh-pkg-slopsquat-not-found',
          target: `${eco}:${name}`,
          cwe: 'CWE-829',
          claim: `Package "${name}" does NOT exist on ${eco} (classic AI hallucination / slopsquatting attack vector)`,
          fix: 'Do not install or blindly register this package name; verify the real package name in official docs.',
        });
      } else if (res.ok) {
        const j = await res.json();
        if (eco === 'npm') {
          const latestVer = j['dist-tags']?.latest || null;
          const latestObj = latestVer ? j.versions?.[latestVer] : null;
          const pubTime = latestVer ? j.time?.[latestVer] : j.time?.modified;
          const ageDays = pubTime ? (Date.now() - Date.parse(pubTime)) / 86_400_000 : null;
          const scripts = latestObj?.scripts || {};
          registryMeta = { latest: latestVer, published_at: pubTime || null, age_days: ageDays != null ? Number(ageDays.toFixed(1)) : null, has_install_script: Boolean(scripts.preinstall || scripts.install || scripts.postinstall) };

          if (ageDays != null && ageDays < quarantineDays) {
            findings.push({
              severity: 'MEDIUM',
              rule: 'sh-pkg-fresh-release-quarantine',
              target: `${eco}:${name}@${latestVer}`,
              cwe: 'CWE-829',
              claim: `${name}@${latestVer} was published only ${ageDays.toFixed(1)} days ago (inside ${quarantineDays}-day supply-chain quarantine window)`,
              fix: `Pin the previous battle-tested version or wait ${quarantineDays} days before upgrading.`,
            });
          }
          for (const hook of ['preinstall', 'install', 'postinstall']) {
            if (scripts[hook] && SUSPICIOUS_SCRIPT_RE.test(scripts[hook])) {
              findings.push({
                severity: 'CRITICAL',
                rule: 'sh-pkg-malicious-install-script',
                target: `${eco}:${name}@${latestVer}`,
                cwe: 'CWE-506',
                claim: `${name}@${latestVer} defines a suspicious ${hook} script that runs shell/network or touches secrets`,
                fix: 'Refuse installation and inspect the package tarball with `--ignore-scripts` in a sandbox first.',
              });
            }
          }
        } else {
          const latestVer = j.info?.version || null;
          const files = j.releases?.[latestVer] || [];
          const pubTime = files[0]?.upload_time_iso_8601 || null;
          const ageDays = pubTime ? (Date.now() - Date.parse(pubTime)) / 86_400_000 : null;
          registryMeta = { latest: latestVer, published_at: pubTime, age_days: ageDays != null ? Number(ageDays.toFixed(1)) : null };
          if (ageDays != null && ageDays < quarantineDays) {
            findings.push({
              severity: 'MEDIUM',
              rule: 'sh-pkg-fresh-release-quarantine',
              target: `${eco}:${name}@${latestVer}`,
              cwe: 'CWE-829',
              claim: `${name}==${latestVer} was uploaded only ${ageDays.toFixed(1)} days ago (inside ${quarantineDays}-day quarantine window)`,
              fix: `Pin an older verified version or inspect wheel/sdist contents before installing.`,
            });
          }
        }
      }
    } catch (err) {
      registryMeta = { error: String(err.message || err).slice(0, 120) };
    }
  }

  const hasCritHigh = findings.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  return {
    ecosystem: eco,
    package: name,
    elapsed_ms: Date.now() - t0,
    verdict: hasCritHigh ? 'BLOCK_BEFORE_INSTALL' : (findings.length ? 'REVIEW_BEFORE_INSTALL' : 'SAFE_TO_INSTALL'),
    registry: registryMeta,
    findings,
  };
}
