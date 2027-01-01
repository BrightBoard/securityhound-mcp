import fs from 'node:fs';
import path from 'node:path';
import { scanMcpIntentMismatch, evaluateCustomPolicies } from './pin_and_guard.mjs';
import { scanCrossFile } from './multifile.mjs';
import { isIacYamlFile, scanIacFile } from './iac_audit.mjs';
import { scanDeepLanguageFile } from './taint_engine.mjs';
import { scanAiSupplyChainFile } from './ai_supply_chain.mjs';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', '.next', 'build', 'out', '.venv', 'venv', '__pycache__',
  'coverage', '.build', 'DerivedData', 'Pods', '.wrangler', '.turbo', 'vendor',
  'worktrees', 'archive', 'testdata', 'fixtures',
]);

const CODE_EXTS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.sql', '.swift', '.sh',
  '.toml', '.plist', '.html', '.yml', '.yaml', '.tf', '.tfvars',
  '.c', '.cc', '.cpp', '.h', '.hpp', '.java', '.kt',
]);

function isInspectableSpecialFile(name) {
  return name === 'Dockerfile' || name.startsWith('Dockerfile.') || name === 'package.json' || name === 'adapter_config.json';
}

const SYSTEM_PROMPT_VHF =
  'You are a calibrated application security triage classifier.\n' +
  'Given a static-analysis finding and its exact surrounding code, output EXACTLY ONE uppercase letter:\n' +
  'V = genuine exploitable security vulnerability (High/Critical)\n' +
  'H = genuine defense-in-depth hardening issue (Low/Medium, real missing header/limit/fallback)\n' +
  'F = false positive (safe code, test/static constant, internal-only RPC, or already mitigated)\n' +
  'Output ONLY V, H, or F. No explanation, no markdown, no punctuation.';

function isTestPath(rel) {
  return /(^|\/)(tests?|__tests__|spec|specs|mocks?)\/|(?:^|\/)test[_-][^/]+\.py$|\.(test|spec)\.[a-z]+$|_test\.(py|go|swift)$|tests\.swift$/i.test(rel);
}

function collectFiles(root, subpaths = null) {
  const roots = subpaths?.length
    ? subpaths.map(s => path.resolve(root, s)).filter(p => p.startsWith(root) && fs.existsSync(p))
    : [root];
  const out = [];

  function walk(dir) {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name) && (!ent.name.startsWith('.') || ent.name === '.github')) {
          walk(path.join(dir, ent.name));
        }
      } else if (ent.isFile()) {
        const full = path.join(dir, ent.name);
        const ext = path.extname(ent.name).toLowerCase();
        const special = isInspectableSpecialFile(ent.name);
        if (!CODE_EXTS.has(ext) && !special) continue;
        const rel = path.relative(root, full).split(path.sep).join('/');
        // Scan YAML inside .github/workflows OR recognized IaC manifests (K8s, docker-compose, CloudFormation)
        if (ext === '.yml' || ext === '.yaml') {
          if (!/(?:^|\/)\.github\/workflows\//.test(rel)) {
            let head = '';
            try { head = fs.readFileSync(full, 'utf8').slice(0, 4096); } catch {}
            if (!isIacYamlFile(rel, head)) continue;
          }
        }
        if (isTestPath(rel)) continue;
        try {
          if (fs.statSync(full).size <= 512_000) out.push({ full, rel, ext: special ? ent.name.toLowerCase() : ext });
        } catch {}
      }
    }
  }

  for (const r of roots) {
    if (fs.statSync(r).isFile()) {
      const ext = path.extname(r).toLowerCase();
      if (CODE_EXTS.has(ext)) {
        out.push({ full: r, rel: path.relative(root, r).split(path.sep).join('/'), ext });
      }
    } else {
      walk(r);
    }
  }
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

function lineOf(txt, pos) {
  let n = 1;
  for (let i = 0; i < pos && i < txt.length; i++) {
    if (txt.charCodeAt(i) === 10) n++;
  }
  return n;
}

/**
 * 2-step Dataflow Slicer: captures file imports/auth middleware declarations,
 * enclosing function signature, and +/- 16 lines around the flagged line.
 */
function buildDataflowContext(txt, lineNo) {
  const lines = txt.split('\n');
  const header = [];
  for (let i = 0; i < Math.min(25, lines.length); i++) {
    const ln = lines[i];
    if (i < 12 || /\b(import|export|const|let|auth|middleware|limit|secret|token|security)\b/i.test(ln)) {
      header.push(`${String(i + 1).padStart(4, ' ')}: ${ln}`);
    }
  }
  // Find nearest enclosing function/method declaration above lineNo
  let fnLine = null;
  for (let i = Math.max(0, lineNo - 2); i >= Math.max(0, lineNo - 80); i--) {
    if (/^\s*(export\s+)?(async\s+)?(function\s+\w+|def\s+\w+|func\s+\w+|app\.(get|post|put|delete|use)\b|const\s+\w+\s*=\s*(async\s*)?\()/.test(lines[i])) {
      fnLine = `${String(i + 1).padStart(4, ' ')}: ${lines[i]}`;
      break;
    }
  }
  const lo = Math.max(1, lineNo - 16);
  const hi = Math.min(lines.length, lineNo + 16);
  const window = [];
  for (let i = lo; i <= hi; i++) {
    window.push(`${String(i).padStart(4, ' ')}: ${lines[i - 1]}`);
  }
  if (lo <= 26) {
    return lines.slice(0, hi).map((ln, i) => `${String(i + 1).padStart(4, ' ')}: ${ln}`).join('\n');
  }
  const parts = [header.join('\n')];
  if (fnLine && !window.includes(fnLine)) parts.push(`  ... enclosing declaration ...\n${fnLine}`);
  parts.push(`  ...\n${window.join('\n')}`);
  return parts.join('\n');
}

export function scanFile(rel, ext, txt, repoAll = {}) {
  const hits = [];
  const lines = txt.split('\n');

  const add = (rule, severity, cwe, pos, claim, fix) => {
    const line = lineOf(txt, pos);
    hits.push({
      file: rel,
      line,
      rule,
      severity,
      cwe,
      claim,
      evidence: (lines[line - 1] || '').trim().slice(0, 140),
      suggested_fix: fix,
    });
  };

  // Universal: hardcoded live credentials / private keys (skip bare PEM header marker constants, docstrings, and stub/mock test servers)
  const isStubFixtureFile = /(?:^|\/)(?:stub|mock|fake|fixture|dummy)[_-]/i.test(rel);
  for (const m of txt.matchAll(/(sk_live_[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g)) {
    if (isStubFixtureFile) continue;
    if (m[0].startsWith('-----BEGIN')) {
      const after = txt.slice(m.index + m[0].length, m.index + m[0].length + 220);
      // A real PEM private key always has a multi-char base64 payload (or END marker after key material), never just a docstring/constant citing the header string.
      const hasRealKeyBody = /\r?\n\s*[A-Za-z0-9+/]{24,}/.test(after) || /\\n[A-Za-z0-9+/]{24,}/.test(after);
      if (!hasRealKeyBody) continue;
    }
    add('sh-hardcoded-live-secret', 'HIGH', 'CWE-798', m.index, 'Hardcoded live API secret or private key in source code', 'Move secret to environment variable / Keychain and rotate the exposed credential.');
  }

  // Cloudflare wrangler.toml
  if (ext === '.toml' && rel.endsWith('wrangler.toml')) {
    const m = /^\s*workers_dev\s*=\s*true\b/m.exec(txt);
    if (m && !txt.includes('workers_dev kept on purpose')) {
      const before = txt.slice(0, m.index);
      const inStaging = /\[env\.staging\]/.test(before) && !/\[env\.prod/.test(before.slice(before.lastIndexOf('[env.staging]')));
      if (!inStaging) {
        add('sh-workers-dev-enabled', 'MEDIUM', 'CWE-284', m.index, 'Alternate workers.dev hostname enabled alongside production Worker', 'Set `workers_dev = false` once a custom domain is active, or document `# security: workers_dev kept on purpose: <reason>`.');
      }
    }
  }

  // JS / TS rules
  if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(ext)) {
    for (const m of txt.matchAll(/\.limit\s*\(\s*\{\s*key\s*:[^}\n]*cf-connecting-ip/gi)) {
      const win = txt.slice(Math.max(0, m.index - 400), m.index + 150);
      if (!/hmac|sha-?256|keyed|hashIp|normalizeIpv6|\/64/i.test(win)) {
        add('sh-raw-ip-ratelimit', 'MEDIUM', 'CWE-770', m.index, 'Rate limit keyed on raw CF-Connecting-IP without IPv6 /64 canonicalization', 'Normalize IPv6 to /64 prefix and HMAC-hash the limiter key before calling `.limit()`.');
      }
    }

    for (const m of txt.matchAll(/digest\s*\(\s*env\.([A-Z0-9_]*(?:TOKEN|SECRET|KEY)[A-Z0-9_]*)\s*(?:\|\||\?\?)\s*['"]['"]\s*\)/g)) {
      add('sh-empty-secret-fallback', 'LOW', 'CWE-287', m.index, `Auth secret env.${m[1]} falls back to empty string before hashing`, `Reject immediately when \`!env.${m[1]}\` instead of hashing an empty string.`);
    }

    for (const m of txt.matchAll(/searchParams\.(?:get|getAll)\(\s*['"](?:key|token|secret|api_?key|admin_?key|stats_?key)['"]\s*\)/gi)) {
      const win = txt.slice(Math.max(0, m.index - 300), m.index + 300);
      if (/STATS_KEY|ADMIN_KEY|ADMIN_TOKEN|timingSafe|bearer/i.test(win)) {
        add('sh-secret-in-url-query', 'MEDIUM', 'CWE-598', m.index, 'Static admin or stats credential accepted via URL query string', 'Require the credential in an Authorization Bearer header and rotate any key previously used in URLs.');
      }
    }

    if (/\bexport\s+default\s*\{\s*async\s+fetch\b/.test(txt)) {
      const hasSec = txt.includes('applySecurityHeaders') || repoAll.includes('applySecurityHeaders');
      const lowAll = repoAll.toLowerCase();
      if (!hasSec && (!lowAll.includes('x-content-type-options') || !lowAll.includes('referrer-policy') || !lowAll.includes('strict-transport-security'))) {
        const mRep = /function\s+(?:reply|json)\b|new\s+Response\(/.exec(txt);
        add('sh-missing-security-headers', 'LOW', 'CWE-693', mRep ? mRep.index : 0, 'Worker responses missing standard security headers (HSTS, nosniff, referrer-policy)', 'Set `strict-transport-security`, `x-content-type-options: nosniff`, and `referrer-policy: no-referrer` on Worker responses.');
      }
    }

    if (/csv|text\/csv/i.test(txt)) {
      for (const m of txt.matchAll(/(?:field|col|column)\s*!==\s*['"][^'"]+['"][^\n]*[=+@-]/gi)) {
        add('sh-csv-formula-exempt', 'LOW', 'CWE-1236', m.index, 'CSV formula guard explicitly exempts a column (e.g. email)', 'Apply formula prefix escaping to every exported CSV column, including email.');
      }
    }

    for (const m of txt.matchAll(/\.(?:prepare|query|exec)\s*\(\s*`([^`]*\$\{[^}]+\}[^`]*)`/gs)) {
      const tpl = m[1];
      const before = txt.slice(0, m.index);
      const interps = [...tpl.matchAll(/\$\{([^}]+)\}/g)].map(x => x[1].trim());
      const isStaticConstDef = name => {
        const defRe = new RegExp(`\\b(?:const|let)\\s+${name}\\s*=\\s*([^;]+)`, 'g');
        let last = null;
        for (const dm of before.matchAll(defRe)) last = dm[1].trim();
        if (!last) return false;
        // Static numeric literal, static single/double-quoted string, or static array of string literals
        if (/^(?:\d+(?:\.\d+)?|'[A-Za-z0-9_.,:\s()=<>-]+'|"[A-Za-z0-9_.,:\s()=<>'-]+"|\[\s*(?:['"][A-Za-z0-9_.,:\s()-]+['"]\s*,?\s*)+\])$/.test(last)) return true;
        // Parameterized `?` placeholders (`x.map(() => '?').join(', ')` or `Array(n).fill('?').join(',')`)
        if (/map\s*\([^;\n]*['"]\?['"]|fill\s*\(\s*['"]\?['"]\s*\)/.test(last)) return true;
        // Static ternary between constant strings/template literals (no nested interpolation)
        if (/\?\s*(?:['"][^'"\n]+['"]|`[^`$]*`)\s*:\s*(?:['"][^'"\n]*['"]|`[^`$]*`)/.test(last)) return true;
        return false;
      };
      const isStaticHelperParam = name => {
        if (!/^(?:table|tbl|col|column)$/i.test(name)) return false;
        const lineStart = before.lastIndexOf('\n') + 1;
        const linePre = before.slice(lineStart);
        // `const fn = table => db.prepare(...)` where every call in the file passes a literal string
        const fnM = /\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=>/.exec(linePre);
        if (fnM && fnM[2] === name) {
          const fnName = fnM[1];
          const calls = [...txt.matchAll(new RegExp(`\\b${fnName}\\s*\\(([^)\\n]+)\\)`, 'g'))];
          if (calls.length > 0 && calls.every(c => /^['"][A-Za-z0-9_]+['"]$/.test(c[1].trim()))) return true;
        }
        // `for (const [table, ...] of [['filings', ...], ...])` hardcoded literal tuple loop
        const loopWin = before.slice(Math.max(0, before.length - 600));
        if (new RegExp(`for\\s*\\(\\s*const\\s*\\[\\s*${name}\\b[\\s\\S]{0,200}\\bof\\s*\\[\\s*\\[\\s*['"][A-Za-z0-9_]+['"]`).test(loopWin)) return true;
        return false;
      };
      const isSafeInterp = e => {
        if (/map\s*\([^;\n]*['"][(\s,?\d$)]+['"]|fill\s*\(\s*['"]\?['"]\s*\)|contactColumns\.join/.test(e)) return true;
        // TypeScript/JS PascalCase enum constants (e.g. FetchStatus.Initial, PendingEventType.Seen)
        if (/^[A-Z][A-Za-z0-9_]*\.[A-Z][A-Za-z0-9_]*$/.test(e)) return true;
        // Static ternary returning only literal strings/templates (no nested `${}` and no req.*)
        if (/^[^?]+\?\s*(?:['"][^'"]*['"]|`[^`$]*`)\s*:\s*(?:['"][^'"]*['"]|`[^`$]*`)$/.test(e) && !/\breq\./.test(e)) return true;
        // `constArr.join(', ')` where `constArr` is a module/local array of static strings
        const joinM = /^([A-Za-z_$][A-Za-z0-9_$]*)\.join\(\s*['"][,\s]+['"]\s*\)$/.exec(e);
        if (joinM && isStaticConstDef(joinM[1])) return true;
        // Local/module identifier proven to be a static constant, `?` placeholder, or literal-only helper param
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(e)) {
          if (isStaticConstDef(e) || isStaticHelperParam(e)) return true;
        }
        return false;
      };
      const unsafe = interps.filter(e => !isSafeInterp(e));
      if (unsafe.length && /\b(SELECT|INSERT|UPDATE|DELETE)\b/i.test(tpl)) {
        add('sh-ts-sqli-interpolation', 'HIGH', 'CWE-89', m.index, `Dynamic interpolation inside SQL template (\`\${${unsafe[0].slice(0, 40)}}\`)`, 'Use bound SQL parameters (`?` / `$1`) instead of interpolating variables into SQL.');
      }
    }

    for (const m of txt.matchAll(/\b(?:eval\s*\(|new\s+Function\s*\()/g)) {
      if (m[0].startsWith('eval') && m.index > 0 && txt[m.index - 1] === '.') continue;
      const lineStart = txt.lastIndexOf('\n', m.index) + 1;
      const linePre = txt.slice(lineStart, m.index);
      if (/^\s*(?:\/\/|\*)/.test(linePre)) continue;
      add('sh-dynamic-eval', 'HIGH', 'CWE-95', m.index, 'Dynamic code execution sink (eval / new Function)', 'Replace dynamic evaluation with a safe parser or explicit allowlist.');
    }

    for (const m of txt.matchAll(/\bdangerouslySetInnerHTML\s*(?:=\s*\{|:\s*\{)/g)) {
      if (m.index > 0 && txt[m.index - 1] === '/') continue;
      const win = txt.slice(Math.max(0, m.index - 120), m.index + 200);
      const isStaticIconMap = /dangerouslySetInnerHTML\s*=\s*\$?\{\{\s*__html\s*:\s*(?:logos|icons|svgs)\[[A-Za-z_$][A-Za-z0-9_$]*\]\s*\}\}/.test(win);
      if (!/DOMPurify|sanitize/i.test(win) && !isStaticIconMap) {
        add('sh-xss-raw-html', 'HIGH', 'CWE-79', m.index, 'Unsanitized HTML rendered via dangerouslySetInnerHTML', 'Sanitize with DOMPurify or render plain escaped JSX text.');
      }
    }

    for (const m of txt.matchAll(/(?:NEXT_PUBLIC|VITE)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|ADMIN_KEY)/g)) {
      add('sh-privileged-client-env', 'HIGH', 'CWE-200', m.index, 'Privileged secret exposed via client-bundled NEXT_PUBLIC_/VITE_ env var', 'Remove the client prefix and use this secret strictly on the server.');
    }

    for (const m of txt.matchAll(/\bjwt\.decode\s*\(/g)) {
      const win = txt.slice(Math.max(0, m.index - 150), m.index + 250);
      if (!/jwt\.verify|verifyJwt|jose/i.test(win)) {
        add('sh-jwt-unverified-decode', 'HIGH', 'CWE-347', m.index, 'JWT decoded without verifying cryptographic signature', 'Use `jwt.verify()` with explicit allowed algorithms and audience validation.');
      }
    }

    for (const m of txt.matchAll(/findUnique\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*:/g)) {
      const win = txt.slice(m.index, m.index + 320);
      const isRouteOrReq = /route\.[tj]s$/.test(rel) || /\breq\.(?:params|query|body)\b/.test(win);
      if (isRouteOrReq && !/\b(orgId|tenantId|userId|accountId)\b/.test(win)) {
        add('sh-unscoped-findunique', 'HIGH', 'CWE-639', m.index, 'API route looks up record by id without tenant/org ownership filter', 'Switch to `findFirst({ where: { id, orgId: session.orgId } })` to enforce tenant isolation.');
      }
    }

    // 1-hop local taint tracking: capture identifiers assigned from req.(query|body|params) or searchParams.get
    const taintedVars = new Set();
    for (const m of txt.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[^;\n]*\b(?:req\.(?:query|body|params)|searchParams\.get\s*\()/g)) {
      if (m[1].length >= 2) taintedVars.add(m[1]);
    }
    for (const m of txt.matchAll(/\b(?:const|let|var)\s*\{\s*([^}]+)\}\s*=\s*req\.(?:query|body|params)\b/g)) {
      for (const part of m[1].split(',')) {
        const name = (part.split(':')[1] || part.split('=')[0] || '').trim();
        if (/^[A-Za-z_$][A-Za-z0-9_$]{1,}$/.test(name)) taintedVars.add(name);
      }
    }
    const taintedPattern = taintedVars.size
      ? new RegExp(`\\b(?:${[...taintedVars].slice(0, 30).join('|')})\\b`)
      : null;

    // String-concatenated SQL (direct or 1-hop tainted; skip pure constant literals, static ternaries, and PRAGMA/sqlite_schema allowlisted column/table builders)
    for (const m of txt.matchAll(/\.(?:query|prepare|exec)\s*\(\s*(['"`])[^'"`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"`]*\1\s*\+\s*([^\n;]+)/gi)) {
      const rhs = m[2].trim();
      if (/^['"`][^'"`]*['"`]\s*(?:\)|,|\+\s*['"`])/.test(rhs)) continue;
      // Static ternary clause with pure string literal branches: `+ (activeColumn ? ' WHERE ZISACTIVE = 1' : '')`
      const rhsWin = txt.slice(m.index, m.index + 220);
      if (/\+\s*\(?\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\?\s*['"][^'"]*['"]\s*:\s*['"][^'"]*['"]\s*\)?/.test(rhsWin) && !/\breq\./.test(rhsWin)) continue;
      // Local identifier proven to come from static column-name array or PRAGMA/sqlite_schema metadata
      const varM = /^([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(rhs);
      if (varM) {
        const vName = varM[1];
        const pre = txt.slice(Math.max(0, m.index - 700), m.index);
        const defRe = new RegExp(`\\b(?:const|let)\\s+${vName}\\s*=\\s*([^;]+)`);
        const dm = defRe.exec(pre);
        const isStaticColBuilder = dm && (
          /^\[\s*(?:['"][A-Za-z0-9_]+['"]\s*,?\s*)+(?:\.\.\.\s*\([^)]*\?\s*\[\s*['"][A-Za-z0-9_]+['"]\s*\]\s*:\s*\[\s*\]\)\s*)?\]\.join\(\s*['"][,\s]+['"]\s*\)/.test(dm[1].trim())
          || /\.map\([^)]*['"]\s+IS\s+NOT\s+NULL['"]\)\.join\(\s*['"]\s+OR\s+['"]\s*\)/.test(dm[1])
        );
        const isSqliteSchemaTable = vName === 'table' && /sqlite_schema|PRAGMA\s+table_info/i.test(pre) && !/\breq\./.test(pre);
        if (isStaticColBuilder || isSqliteSchemaTable) continue;
      }
      add('sh-ts-sqli-concat', 'HIGH', 'CWE-89', m.index, 'SQL statement built via string concatenation', 'Use bound SQL parameters (`?` / `$1` / `replacements`) instead of concatenating variables into SQL.');
    }

    // NoSQL injection ($where with dynamic value OR Mongo find/update with tainted $ne/$gt or raw req.body)
    for (const m of txt.matchAll(/\$where\s*:\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)/g)) {
      const win = txt.slice(Math.max(0, m.index - 120), m.index + 160);
      // Skip Socrata Open Data REST query params (`{ $select: ..., $where: ... }`), not MongoDB
      if (/\$select\s*:/.test(win) && !/\.(?:find|findOne|aggregate|collection)\b/.test(win)) continue;
      add('sh-nosql-injection', 'HIGH', 'CWE-943', m.index, 'Dynamic input interpolated into MongoDB $where operator (NoSQL injection)', 'Replace `$where` with parameterized field filters and validate input types explicitly.');
    }
    for (const m of txt.matchAll(/\.(?:find|findOne|update|deleteOne|deleteMany)\s*\(\s*\{[^}\n]{0,140}\b(?:req\.(?:body|query)|\$where)\b/g)) {
      add('sh-nosql-injection', 'HIGH', 'CWE-943', m.index, 'Unvalidated request object or $where passed directly into NoSQL query filter', 'Extract and validate primitive field types (e.g. String(id)) before building NoSQL query objects.');
    }

    // Command execution / VM sandbox escape / Server-Side Template Injection
    for (const m of txt.matchAll(/\b(?:child_process\.exec|execSync|vm\.runIn(?:New|This)?Context)\s*\(/g)) {
      const win = txt.slice(m.index, m.index + 240);
      if (/\$\{|req\.|\+/.test(win) || (taintedPattern && taintedPattern.test(win))) {
        add('sh-js-cmd-or-vm-injection', 'HIGH', 'CWE-78', m.index, 'Dynamic or request-derived input passed into shell exec or Node vm context', 'Use `execFile` with an explicit argument array or remove dynamic code execution.');
      }
    }
    for (const m of txt.matchAll(/\b(?:pug\.compile|ejs\.render|nunjucks\.renderString|handlebars\.compile)\s*\(/g)) {
      const win = txt.slice(m.index, m.index + 200);
      if (/req\.|\$\{|\+/.test(win) || (taintedPattern && taintedPattern.test(win))) {
        add('sh-js-ssti', 'HIGH', 'CWE-1336', m.index, 'User-controlled input compiled directly as a server-side template (SSTI)', 'Render a static template file and pass user data strictly as escaped template variables.');
      }
    }

    // Unvalidated SSRF (direct req.* or 1-hop tainted variable; skip internal Worker service bindings `.fetch(` & encoded query params on static paths)
    for (const m of txt.matchAll(/(?<!\.)\b(?:fetch|axios\.(?:get|post|request)|http\.get|https\.get|request\.get)\s*\(([^)\n]{1,180})\)/g)) {
      const arg = m[1];
      const isUser = /\breq\.(?:query|body|params)\b/.test(arg) || (taintedPattern && taintedPattern.test(arg));
      if (!isUser) continue;
      // Ignore fixed-host/relative path with strictly encodeURIComponent(var) query arg
      if (/^['"`]\/|^jsonRequest\s*\(|encodeURIComponent\s*\(/.test(arg.trim())) continue;
      const win = txt.slice(Math.max(0, m.index - 260), m.index + 160);
      if (!/ALLOWED_HOSTS|isPublicIp|assertPublic|allowlist/i.test(win)) {
        add('sh-ssrf-unvalidated-fetch', 'HIGH', 'CWE-918', m.index, 'Outbound HTTP request uses unvalidated user-controlled URL (SSRF)', 'Validate URL protocol (https only), enforce a strict host allowlist, and block private/loopback IPs.');
      }
    }

    // Open redirect (direct req.* or 1-hop tainted variable)
    for (const m of txt.matchAll(/\b(?:res\.redirect|Response\.redirect)\s*\(([^)\n]{1,160})\)/g)) {
      const arg = m[1];
      const isUser = /\b(?:req\.(?:query|body|params)|searchParams\.get)\b/.test(arg) || (taintedPattern && taintedPattern.test(arg));
      if (!isUser) continue;
      const win = txt.slice(Math.max(0, m.index - 260), m.index + 160);
      if (!/ALLOWED_REDIRECT|allowlist|startsWith\s*\(\s*['"]\/['"]\s*\)/i.test(win)) {
        add('sh-open-redirect', 'MEDIUM', 'CWE-601', m.index, 'Redirect target taken from user-supplied input without strict origin validation (Open Redirect)', 'Restrict redirects to relative paths or an explicit allowlist of trusted origins.');
      }
    }

    // Path traversal into sendFile / readFile (direct req.* or 1-hop tainted variable)
    for (const m of txt.matchAll(/\b(?:res\.sendFile|fs\.readFile(?:Sync)?|fs\.createReadStream)\s*\(([^)\n]{1,200})\)/g)) {
      const arg = m[1];
      const isUser = /\breq\.(?:params|query|body)\b/.test(arg) || (taintedPattern && taintedPattern.test(arg));
      if (!isUser) continue;
      const win = txt.slice(Math.max(0, m.index - 320), m.index + 120);
      if (!/startsWith\s*\(|path\.basename\s*\(/i.test(win)) {
        add('sh-path-traversal', 'HIGH', 'CWE-22', m.index, 'File read or sendFile uses unvalidated request path input (Path Traversal)', 'Canonicalize with `path.resolve()` and verify the resolved path starts with the intended base directory.');
      }
    }

    // Mass assignment on user/account models
    for (const m of txt.matchAll(/\b(?:User|Account|Profile)\.(?:create|update|findByIdAndUpdate)\s*\([^)\n]*\breq\.body\b/g)) {
      add('sh-mass-assignment', 'MEDIUM', 'CWE-915', m.index, 'Raw req.body passed directly into user/account model write (Mass Assignment)', 'Destructure and allowlist only user-editable fields (never accept role/isAdmin/plan from req.body).');
    }

    // JWT alg:none
    for (const m of txt.matchAll(/algorithms\s*:\s*\[[^\]]*['"]none['"]/gi)) {
      add('sh-jwt-weak-alg', 'HIGH', 'CWE-347', m.index, 'JWT verification explicitly allows the unsigned "none" algorithm', 'Remove "none" and pin an explicit cryptographic algorithm (e.g. RS256 or ES256).');
    }

    // Unverified webhook handler (Stripe / GitHub / Slack / generic webhook route missing signature verification)
    if (/(?:webhook|stripe|github-hook|slack-events)/i.test(rel) || /\b(?:app|router)\.(?:post|all)\s*\(\s*['"][^'"]*webhook[^'"]*['"]/i.test(txt)) {
      const mHook = /\b(?:req\.body|request\.(?:json|text)\s*\()/i.exec(txt);
      const hasSigCheck = /constructEvent|timingSafeEqual|x-hub-signature|stripe-signature|x-slack-signature|svix-signature|verifyWebhook|verifySignature|createHmac|crypto\.subtle\.verify/i.test(txt);
      if (mHook && !hasSigCheck) {
        add('sh-unverified-webhook', 'HIGH', 'CWE-345', mHook.index, 'Webhook handler parses incoming payload without cryptographic signature verification', 'Verify the raw request body with the provider webhook secret (e.g. `stripe.webhooks.constructEvent` or HMAC + `timingSafeEqual`) before trusting payload fields.');
      }
    }

    // Non-constant-time secret comparison (`===` / `!==` against env secret/token/signature)
    for (const m of txt.matchAll(/(?:\b(?:token|secret|apiKey|api_key|signature|hmac|authHeader|providedKey|bearer)\b\s*(?:===?|!==?)\s*(?:env|process\.env)\.[A-Z0-9_]*(?:TOKEN|SECRET|KEY|SIG)[A-Z0-9_]*|(?:env|process\.env)\.[A-Z0-9_]*(?:TOKEN|SECRET|KEY|SIG)[A-Z0-9_]*\s*(?:===?|!==?)\s*\b(?:token|secret|apiKey|api_key|signature|hmac|authHeader|providedKey|bearer)\b)/gi)) {
      const win = txt.slice(Math.max(0, m.index - 120), m.index + 160);
      if (!/timingSafeEqual|subtle\.digest|constantTime/i.test(win)) {
        add('sh-timing-attack-secret-compare', 'MEDIUM', 'CWE-208', m.index, 'Secret or webhook signature compared with non-constant-time `===` operator (timing side-channel)', 'Hash or encode both values and compare with `crypto.timingSafeEqual` (or Web Crypto HMAC verification).');
      }
    }

    // Wildcard CORS paired with Access-Control-Allow-Credentials: true
    const mCorsWild = /['"]Access-Control-Allow-Origin['"]\s*[:=,]\s*['"]\*['"]/i.exec(txt);
    if (mCorsWild && /['"]Access-Control-Allow-Credentials['"]\s*[:=,]\s*(?:['"]true['"]|true)/i.test(txt)) {
      add('sh-cors-wildcard-credentials', 'HIGH', 'CWE-942', mCorsWild.index, 'Wildcard CORS origin (`*`) configured alongside `Access-Control-Allow-Credentials: true`', 'Replace `*` with an explicit allowlist of trusted origins when credentials are enabled.');
    }

    // OAuth token stored in browser localStorage / sessionStorage (XSS instant account takeover)
    for (const m of txt.matchAll(/\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"][^'"]*(?:access_?token|refresh_?token|oauth|linkedin_?token|meta_?token|session_?token|id_?token|jwt|auth_?token)[^'"]*['"]/gi)) {
      add('sh-oauth-token-in-client-storage', 'HIGH', 'CWE-922', m.index, 'OAuth or session token stored in browser localStorage/sessionStorage (readable by any XSS script)', 'Store OAuth/session tokens strictly on the server or inside `HttpOnly; Secure; SameSite=Lax` cookies.');
    }

    // OAuth authorize/callback handler missing cryptographic state parameter (OAuth CSRF / account-linking takeover)
    if (/(?:oauth|auth\/callback|linkedin\.com\/oauth|facebook\.com\/[^\n]*oauth|accounts\.google\.com\/o\/oauth2)/i.test(txt)) {
      const noComments = txt.replace(/(?<!:)\/\/[^\n]*/g, m => ' '.repeat(m.length)).replace(/\/\*[\s\S]*?\*\//g, m => ' '.repeat(m.length));
      const mAuthUrl = /(?:linkedin\.com\/oauth|facebook\.com\/[^\n]*oauth|accounts\.google\.com\/o\/oauth2|\/oauth\/authorize|oauth\/callback)/i.exec(noComments);
      const isPlaceholderExample = mAuthUrl && /placeholder\s*=\s*["'][^"']*example\.com/i.test(txt.slice(Math.max(0, mAuthUrl.index - 40), mAuthUrl.index + 60));
      const delegatesToOauthModule = /from\s+['"][^'"]*oauth[^'"]*['"]/i.test(txt) && /\b(?:code_verifier|code_challenge|pkce|state\s*=\s*random|verifyState|takeSocialFlow)\b/i.test(repoAll);
      const isServerBoundPostForm = mAuthUrl
        && /<form\b[^>]*action\s*=\s*['"]\/oauth\/authorize['"][^>]*>/i.test(txt.slice(Math.max(0, mAuthUrl.index - 80), mAuthUrl.index + 260))
        && /\b(?:name\s*=\s*['"](?:flow|csrf_token|csrf)['"]|flowId|csrfToken)\b/i.test(txt.slice(mAuthUrl.index, mAuthUrl.index + 320));
      if (mAuthUrl && !isPlaceholderExample && !/\bstate\b/i.test(txt) && !/pkce|code_verifier|code_challenge/i.test(txt) && !delegatesToOauthModule && !isServerBoundPostForm) {
        add('sh-oauth-missing-state', 'HIGH', 'CWE-352', mAuthUrl.index, 'OAuth authorization or callback flow lacks cryptographic `state` parameter validation (OAuth CSRF risk)', 'Generate a session-bound random `state` (and PKCE `code_challenge`) on authorize and verify it with `timingSafeEqual` on callback.');
      }
      for (const mRedir of txt.matchAll(/\bredirect_uri\s*[:=]\s*[^\n,;]*(?:req\.(?:query|body)|searchParams\.get)/gi)) {
        const win = txt.slice(Math.max(0, mRedir.index - 220), mRedir.index + 220);
        if (!/ALLOWED_REDIRECT|allowlist|startsWith\s*\(\s*['"]\/['"]\s*\)/i.test(win)) {
          add('sh-oauth-open-redirect-uri', 'HIGH', 'CWE-601', mRedir.index, 'OAuth `redirect_uri` taken dynamically from request input without strict origin allowlist', 'Hardcode or strictly allowlist exact OAuth callback URLs on the server.');
        }
      }
    }

    // Session/auth cookie set without HttpOnly or Secure flag
    for (const m of txt.matchAll(/res\.cookie\s*\(\s*['"](?:[^'"]*(?:session|auth|token|sid|jwt|oauth)[^'"]*)['"]\s*,[^,]+,\s*\{([^}]+)\}/gi)) {
      const opts = m[1];
      if (!/httpOnly\s*:\s*true/i.test(opts) || !/secure\s*:\s*true/i.test(opts)) {
        add('sh-cookie-missing-flags', 'MEDIUM', 'CWE-614', m.index, 'Auth/session cookie set without both `httpOnly: true` and `secure: true`', 'Set `{ httpOnly: true, secure: true, sameSite: "lax" }` on all auth and session cookies.');
      }
    }
  }

  // GitHub Actions workflow supply-chain, injection & exfiltration rules (also catches nested .github/workflows/ in deps/monorepos)
  if ((ext === '.yml' || ext === '.yaml') && /(?:^|\/)\.github\/workflows\//.test(rel)) {
    for (const m of txt.matchAll(/^\s*-?\s*uses\s*:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^\s#]+)/gm)) {
      const ref = m[2].trim();
      if (!/^[0-9a-f]{40}$/i.test(ref)) {
        add('sh-gha-unpinned-action', 'MEDIUM', 'CWE-829', m.index, `GitHub Action ${m[1]}@${ref} uses a mutable tag/branch instead of a full 40-char commit SHA`, `Pin \`${m[1]}\` to an immutable 40-character commit SHA (e.g. \`uses: ${m[1]}@<40-char-sha> # ${ref}\`).`);
      }
    }
    if (/pull_request_target/i.test(txt)) {
      for (const m of txt.matchAll(/\$\{\{\s*github\.event\.pull_request\.(?:title|body|head\.ref|head\.label)\s*\}\}/g)) {
        add('sh-gha-pr-target-injection', 'HIGH', 'CWE-94', m.index, 'Untrusted pull_request_target metadata interpolated directly into workflow shell command', 'Pass PR metadata via an intermediate environment variable instead of inline `${{ ... }}` interpolation.');
      }
    }
    for (const m of txt.matchAll(/(?:curl|wget)\b[^\n|]*\|\s*(?:bash|sh|zsh|python3?|node)\b/gi)) {
      add('sh-gha-remote-script-exec', 'HIGH', 'CWE-829', m.index, 'GitHub Actions workflow pipes remote download directly into a shell or interpreter', 'Pin and verify a local script or SHA-256 checksummed binary instead of piping remote URLs into a shell.');
    }
    for (const m of txt.matchAll(/base64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:bash|sh|zsh|python3?|node)\b/gi)) {
      add('sh-gha-obfuscated-exec', 'HIGH', 'CWE-506', m.index, 'GitHub Actions workflow executes base64-decoded payload directly (supply-chain backdoor pattern)', 'Remove obfuscated execution and inspect the workflow diff for unauthorized tampering.');
    }
    for (const m of txt.matchAll(/(?:curl|wget)\b[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/gi)) {
      const line = m[0];
      if (!/https:\/\/(?:api\.github\.com|uploads\.github\.com|registry\.npmjs\.org|upload\.pypi\.org|api\.cloudflare\.com)\b/i.test(line)) {
        add('sh-gha-secret-exfil', 'HIGH', 'CWE-200', m.index, 'GitHub Actions secret interpolated directly into outbound curl/wget command to a non-registry endpoint', 'Verify the destination host, pass secrets only via scoped `env:` variables, and restrict egress in CI.');
      }
    }
    for (const m of txt.matchAll(/^\s*permissions\s*:\s*write-all\b/gm)) {
      add('sh-gha-excessive-permissions', 'MEDIUM', 'CWE-250', m.index, 'GitHub Actions workflow grants blanket `permissions: write-all`', 'Replace `write-all` with least-privilege permissions (e.g. `contents: read`).');
    }
  }

  // SQL / Supabase RLS
  if (ext === '.sql') {
    const m = /USING\s*\(\s*true\s*\)/i.exec(txt);
    if (m && /\b(token|secret|email|password|billing|oauth|credential|api_key)\b/i.test(txt)) {
      add('sh-rls-using-true', 'HIGH', 'CWE-284', m.index, 'Permissive RLS USING (true) on sensitive table', 'Restrict RLS policy to the authenticated owner or org member (`auth.uid()`).');
    }
  }

  // Python rules
  if (ext === '.py') {
    for (const m of txt.matchAll(/subprocess\.(?:run|Popen|call|check_output|check_call)\s*\((?:[^)(]|\([^)]*\))*shell\s*=\s*True/gs)) {
      add('sh-py-subprocess-shell-true', 'HIGH', 'CWE-78', m.index, 'Python subprocess executed with shell=True', 'Pass an explicit argument array with `shell=False`.');
    }
    for (const m of txt.matchAll(/\byaml\.load\s*\([^)]*\)/g)) {
      if (!/SafeLoader|CSafeLoader/.test(m[0])) {
        const loaderM = /Loader\s*=\s*([A-Za-z0-9_]+)/.exec(m[0]);
        const isSafeSubclass = loaderM && new RegExp(`class\\s+${loaderM[1]}\\s*\\([^)]*(?:SafeLoader|CSafeLoader)[^)]*\\)`).test(txt);
        if (!isSafeSubclass) {
          add('sh-py-unsafe-yaml', 'HIGH', 'CWE-502', m.index, 'yaml.load() called without SafeLoader', 'Use `yaml.safe_load()` instead of `yaml.load()`.');
        }
      }
    }
    for (const m of txt.matchAll(/(?:requests|httpx|urllib|session|client|aiohttp|http)[^\n]{0,120}\bverify\s*=\s*False\b|ssl\._create_unverified_context/gi)) {
      add('sh-py-tls-verify-disabled', 'HIGH', 'CWE-295', m.index, 'TLS certificate verification disabled', 'Re-enable default TLS certificate verification.');
    }
    for (const m of txt.matchAll(/\.execute\s*\(\s*f['"][^'"]*\{[^}]+\}/g)) {
      add('sh-py-sqli-fstring', 'HIGH', 'CWE-89', m.index, 'SQL query built via Python f-string interpolation', 'Use parameterized queries (`?` / `%s` bindings).');
    }
  }

  // Swift / plist / shell
  if (ext === '.plist') {
    const m = /<key>NSAllowsArbitraryLoads<\/key>\s*<true\s*\/>/.exec(txt);
    if (m) add('sh-plist-ats-disabled', 'MEDIUM', 'CWE-319', m.index, 'Info.plist sets NSAllowsArbitraryLoads=true', 'Enforce HTTPS via App Transport Security and scope any local exception narrowly.');
  }
  if (ext === '.sh') {
    for (const m of txt.matchAll(/curl\b[^\n|]*\|\s*(?:bash|sh|zsh)\b/g)) {
      add('sh-curl-pipe-shell', 'HIGH', 'CWE-829', m.index, 'Shell script pipes remote curl output directly into shell', 'Download, verify SHA-256 checksum, then execute.');
    }
  }

  // End-of-Life (EOL) container base images & Node engine posture
  if (ext === 'dockerfile' || ext.startsWith('dockerfile.')) {
    for (const m of txt.matchAll(/^\s*FROM\s+(?:docker\.io\/library\/)?(node:(?:12|14|16|18)\b|python:(?:2\.\d+|3\.[6-9])\b|php:(?:5\.\d+|7\.\d+)\b|ubuntu:(?:16\.04|18\.04|20\.04)\b)/gim)) {
      add('sh-eol-runtime', 'MEDIUM', 'CWE-1104', m.index, `Dockerfile uses End-of-Life base image "${m[1]}" with no active security patches`, 'Upgrade the base image to a currently supported LTS release (e.g. node:22-alpine, python:3.12-slim, ubuntu:24.04).');
    }
  }
  if (ext === 'package.json') {
    const m = /"node"\s*:\s*"(?:>=?\s*|[\^~]?)(1[0-9])(?:\.|"|\s)/i.exec(txt);
    if (m && Number(m[1]) < 20) {
      add('sh-eol-runtime', 'MEDIUM', 'CWE-1104', m.index, `package.json declares End-of-Life Node.js engine floor (${m[1]}.x)`, 'Upgrade engines.node to ">=20.0.0" or ">=22.0.0" LTS.');
    }
  }

  return hits;
}

async function triageWithOllama(repoName, finding, context, ollamaUrl, model, calibration = null) {
  const parsedJudge = new URL(ollamaUrl);
  const isLoopback = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(parsedJudge.hostname.toLowerCase());
  if (!['http:', 'https:'].includes(parsedJudge.protocol)) {
    throw new Error(`Refusing unsupported judge protocol (${parsedJudge.protocol}).`);
  }
  if (!isLoopback && process.env.SECHOUND_ALLOW_REMOTE_JUDGE !== '1') {
    throw new Error(`Refusing non-loopback judge endpoint (${parsedJudge.hostname}); set SECHOUND_ALLOW_REMOTE_JUDGE=1 to opt in.`);
  }
  const prompt =
    `Repo: ${repoName}\nFile: ${finding.file}:${finding.line}\n` +
    `Rule: ${finding.rule} (${finding.severity})\nClaim: ${finding.claim}\n\n` +
    `Code context around line ${finding.line}:\n\`\`\`\n${context}\n\`\`\`\n\nLabel (V, H, or F):`;
  const resp = await fetch(ollamaUrl, {
    method: 'POST',
    redirect: 'error',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      model,
      messages: [
        { role: 'system', content: SYSTEM_PROMPT_VHF },
        { role: 'user', content: prompt },
      ],
      stream: false,
      think: false,
      logprobs: true,
      top_logprobs: 10,
      options: { temperature: 0, num_predict: 1 },
    }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!resp.ok) throw new Error(`Ollama HTTP ${resp.status}`);
  const data = await resp.json();
  const probs = { V: 0, H: 0, F: 0 };
  const topLp = data?.logprobs?.[0]?.top_logprobs || [];
  for (const item of topLp) {
    const tok = String(item.token || '').trim().toUpperCase();
    if (tok in probs) probs[tok] += Math.exp(item.logprob);
  }
  const sum = probs.V + probs.H + probs.F;
  if (sum > 0) {
    probs.V /= sum; probs.H /= sum; probs.F /= sum;
  }
  // Apply post-hoc Temperature Scaling + Conformal Abstention threshold when calibrated
  const T = Number(calibration?.temperature_T) > 0 ? Number(calibration.temperature_T) : 1.0;
  const tau = Number(calibration?.conformal_abstention?.tau) > 0 ? Number(calibration.conformal_abstention.tau) : 0.80;
  const eps = 1e-12;
  const scaledLogits = Object.fromEntries(Object.entries(probs).map(([k, v]) => [k, Math.log(Math.max(v, eps)) / T]));
  const maxL = Math.max(...Object.values(scaledLogits));
  const exps = Object.fromEntries(Object.entries(scaledLogits).map(([k, v]) => [k, Math.exp(v - maxL)]));
  const expSum = Object.values(exps).reduce((a, b) => a + b, 0) || 1;
  const calProbs = Object.fromEntries(Object.entries(exps).map(([k, v]) => [k, v / expSum]));

  const ranked = Object.entries(calProbs).sort((a, b) => b[1] - a[1]);
  const [verdict, prob] = ranked[0];
  const margin = prob - ranked[1][1];
  const escalate = prob < tau || (T === 1.0 && margin < 0.40);
  return {
    verdict: escalate ? 'UNCLEAR_ESCALATE' : verdict,
    top_label: verdict,
    prob: Number(prob.toFixed(4)),
    margin: Number(margin.toFixed(4)),
    temperature_T: T,
    conformal_tau: tau,
    escalate,
  };
}

export async function scanRepository({
  repoPath,
  subpaths = null,
  useLocalJudge = false,
  ollamaUrl = process.env.SECURITYHOUND_OLLAMA_URL || 'http://127.0.0.1:11434/api/chat',
  judgeModel = process.env.SECURITYHOUND_JUDGE_MODEL || 'qwen3.5:4b',
  calibrationPath = process.env.SECURITYHOUND_CALIBRATION_JSON || null,
}) {
  const root = path.resolve(repoPath);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Repository path does not exist or is not a directory: ${root}`);
  }
  let calibration = null;
  if (calibrationPath && fs.existsSync(calibrationPath)) {
    try { calibration = JSON.parse(fs.readFileSync(calibrationPath, 'utf8')); } catch {}
  }
  const t0 = Date.now();
  const files = collectFiles(root, subpaths);
  const langs = {};
  const texts = new Map();
  const surfaces = { auth_files: 0, html_files: 0, sql_storage_files: 0, outbound_fetch_files: 0, config_files: 0 };

  for (const f of files) {
    langs[f.ext] = (langs[f.ext] || 0) + 1;
    const txt = fs.readFileSync(f.full, 'utf8');
    texts.set(f.rel, { ext: f.ext, txt });
    if (/(oauth|auth|token|session|jwt|passkey|secret|admin)/i.test(f.rel)) surfaces.auth_files++;
    if (f.ext === '.html' || /text\/html/i.test(txt)) surfaces.html_files++;
    if (f.ext === '.sql' || /\.(prepare|exec|query)\s*\(/.test(txt)) surfaces.sql_storage_files++;
    if (/\bfetch\s*\(|requests\.(get|post)/.test(txt)) surfaces.outbound_fetch_files++;
    if (f.ext === '.toml' || f.ext === '.plist') surfaces.config_files++;
  }

  const repoAll = [...texts.values()].map(x => x.txt).join('\n');
  const rawFindings = [];
  for (const [rel, { ext, txt }] of texts.entries()) {
    for (const h of scanFile(rel, ext, txt, repoAll)) {
      rawFindings.push({ ...h, context: buildDataflowContext(txt, h.line) });
    }
    for (const h of scanIacFile(rel, ext, txt)) {
      rawFindings.push({ ...h, context: buildDataflowContext(txt, h.line) });
    }
    for (const h of scanDeepLanguageFile(rel, ext, txt)) {
      rawFindings.push({ ...h, context: buildDataflowContext(txt, h.line) });
    }
    for (const h of scanAiSupplyChainFile(rel, ext, txt)) {
      rawFindings.push({ ...h, context: buildDataflowContext(txt, h.line) });
    }
  }
  // Cross-file analysis: exported taint sinks, cross-file IDOR, missing auth middleware on sibling routes, TOCTOU payment races
  const crossFile = scanCrossFile(texts);
  for (const cf of crossFile.findings) {
    const entry = texts.get(cf.file);
    rawFindings.push({ ...cf, context: entry ? buildDataflowContext(entry.txt, cf.line) : '' });
  }
  // v0.10.0: MCP intent-mismatch (readOnlyHint vs undeclared write/exec) & plain-English .securityhound.md policies
  for (const im of scanMcpIntentMismatch(root)) {
    rawFindings.push({ ...im, line: im.line || 1, context: '' });
  }
  const customPol = evaluateCustomPolicies(root);
  for (const cp of customPol.findings) {
    rawFindings.push({ ...cp, line: cp.line || 1, context: '' });
  }

  let judgeStatus = 'disabled';
  const findings = [];
  let suppressed = 0;

  for (const f of rawFindings) {
    if (useLocalJudge) {
      try {
        const t = await triageWithOllama(path.basename(root), f, f.context, ollamaUrl, judgeModel, calibration);
        judgeStatus = calibration ? `ollama:${judgeModel} (calibrated T=${t.temperature_T}, tau=${t.conformal_tau})` : `ollama:${judgeModel}`;
        if (t.verdict === 'F' && !t.escalate) {
          suppressed++;
          continue;
        }
        findings.push({ ...f, judge: t });
      } catch (err) {
        judgeStatus = `unavailable (${err.message})`;
        findings.push(f);
      }
    } else {
      findings.push(f);
    }
  }

  // Trim large context from output payload & attach agent-ready fix + auto-verify spec for Claude/Codex/Gemini/Copilot
  const cleanFindings = findings.map(({ context, ...rest }) => ({
    ...rest,
    agent_fix_spec: {
      target_file: rest.file,
      target_line: rest.line,
      fix_action: rest.suggested_fix,
      verify_tool: 'securityhound_verify_fix',
      verify_args: { repoPath: root, changedFiles: [rest.file] },
    },
  }));

  return {
    repo: path.basename(root),
    repo_path: root,
    elapsed_ms: Date.now() - t0,
    judge_status: judgeStatus,
    summary: {
      files_scanned: files.length,
      layer0_candidates: rawFindings.length,
      suppressed_false_positives: suppressed,
      active_findings: cleanFindings.length,
      by_severity: {
        HIGH: cleanFindings.filter(x => x.severity === 'HIGH').length,
        MEDIUM: cleanFindings.filter(x => x.severity === 'MEDIUM').length,
        LOW: cleanFindings.filter(x => x.severity === 'LOW').length,
      },
    },
    coverage_receipt: {
      files_scanned: files.length,
      languages: langs,
      surfaces_mapped: surfaces,
      checked: [
        'Hardcoded live secrets and private keys',
        'SQL template/concatenation injection, NoSQL $where injection, and Python f-string SQL',
        'SSRF unvalidated outbound fetches, path traversal, open redirects, and mass assignment',
        'JWT unverified decode / alg:none, empty-string secret fallbacks, URL query admin secrets, non-constant-time secret comparisons',
        'Unverified webhook handlers, wildcard CORS + credentials, unscoped multi-tenant IDOR (Prisma findUnique), and permissive Supabase RLS',
        'GitHub Actions unpinned action tags, pull_request_target injection, remote script pipes, obfuscated base64 execution, secret exfiltration, and write-all permissions',
        'Cloudflare Worker security headers, raw IPv6 rate-limiting, workers_dev exposure',
        'Unsanitized dangerouslySetInnerHTML, dynamic eval, privileged client env vars',
        'Cross-file multi-hop (up to 4 hops) exported-helper taint tracking (SQLi/CMDi/SSRF/path-traversal), cross-file IDOR, missing auth middleware on sibling routes, and TOCTOU balance/payment races',
        'Cloud IaC & containers: Terraform (public S3, wildcard IAM, open 0.0.0.0/0 SGs, unencrypted/public DB), Kubernetes (privileged/hostNamespace/root/RBAC/hostPath), Dockerfile & docker-compose',
        'Deep multi-language checks: C/C++ (use-after-free, unsafe copy, format string, alloc overflow, system), Java/Spring (JDBC SQLi, deserialization, XXE, Runtime.exec), Go (fmt.Sprintf SQLi, exec.Command, template.HTML, InsecureSkipVerify)',
        'Enterprise AI agent & model supply chain: CaMeL untrusted-to-privileged sink boundaries, Z-PEFT LoRA adapter_config anomalies, unsafe torch.load/pickle RCE, unpinned trust_remote_code, and hidden Unicode tag/bidi stealth',
        'CSV formula exemptions, Python shell=True / unsafe YAML / disabled TLS, curl-pipe-shell, iOS ATS',
      ],
      cross_file_stats: {
        exported_sinks_indexed: crossFile.exported_sinks_indexed,
        route_files_audited: crossFile.route_files_audited,
        protected_routes_seen: crossFile.protected_routes_seen,
      },
      blind_spots: [
        'Static call-graph covers direct ES module exports and sibling route patterns; dynamic runtime reflection, multi-service RPC boundaries, and complex multi-step business-logic workflows still need runtime tests',
        'Does not inspect private runtime environment variables, cloud IAM dashboards, or database state',
        'Run securityhound_audit_deps for third-party packages and securityhound_audit_live for deployed TLS/headers',
      ],
    },
    findings: cleanFindings,
  };
}
