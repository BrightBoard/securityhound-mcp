import path from 'node:path';

const JS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const ROUTE_EXTS = new Set([...JS_EXTS, '.py', '.go']);

function lineOf(txt, pos) {
  let n = 1;
  for (let i = 0; i < pos && i < txt.length; i++) {
    if (txt.charCodeAt(i) === 10) n++;
  }
  return n;
}

const AUTH_SIGNAL_RE = /\b(requireAuth|requireAdmin|authenticate|isAuthenticated|verifyJwt|verifyToken|getSession|getServerSession|currentUser|authMiddleware|withAuth|checkAuth|verifyApiKey|verifyBearer|timingSafeEqual|constructEvent|assertAuthorized|ensureAuth|ctx\.auth|req\.user|session\.user|locals\.user|Depends\s*\(\s*[a-zA-Z0-9_.]*(?:user|auth|admin|key|token|session|verify|permission|role)|login_required|permission_required|IsAuthenticated|jwt_required|RequireAuth|AuthMiddleware)\b/i;

const SENSITIVE_OP_RE = /\b(delete|destroy|remove|drop|refund|payout|transfer|withdraw|charge|billing|subscription|invoice|role|isAdmin|password|apiKey|secret|token|export|updateMany|deleteMany)\b/i;

const OWNERSHIP_FIELD_RE = /\b(userId|user_id|orgId|org_id|tenantId|tenant_id|accountId|account_id|ownerId|owner_id|workspaceId|workspace_id|session\.user|req\.user)\b/;

/**
 * Extract exported helper functions whose parameters flow into a dangerous sink
 * (SQL, shell, outbound fetch, file read, or unscoped DB ID lookup).
 */
function buildExportedSinkIndex(texts) {
  const sinks = new Map(); // fnName -> { file, line, paramIndex, paramName, kind, cwe }

  for (const [rel, { ext, txt }] of texts.entries()) {
    if (!JS_EXTS.has(ext)) continue;

    // Match `export [async] function name(a, b) { ... }` (bounded window of 1200 chars)
    const fnRe = /export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]{1,180})\)\s*\{/g;
    for (const m of txt.matchAll(fnRe)) {
      const fnName = m[1];
      if (fnName.length < 3 || /^(get|set|is|has|to|format|parse)$/i.test(fnName)) continue;
      const params = m[2].split(',').map(p => p.trim().replace(/^\{|\}$/g, '').split(/[=:]/)[0].trim()).filter(Boolean);
      const body = txt.slice(m.index + m[0].length, m.index + m[0].length + 1400);
      const line = lineOf(txt, m.index);

      for (let i = 0; i < params.length; i++) {
        const p = params[i];
        if (!/^[A-Za-z_$][A-Za-z0-9_$]{1,}$/.test(p)) continue;
        const pEsc = p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const pWord = new RegExp(`\\b${pEsc}\\b`);
        if (!pWord.test(body)) continue;

        // 1. Dynamic SQL interpolation or concat using param
        if (new RegExp(`\\.(?:query|prepare|exec)\\s*\\([^\\n;]*\\$\\{[^}]*\\b${pEsc}\\b|\\.(?:query|prepare|exec)\\s*\\([^\\n;]*\\+\\s*${pEsc}\\b`).test(body)
          && /\b(SELECT|INSERT|UPDATE|DELETE)\b/i.test(body)) {
          sinks.set(fnName, { file: rel, line, paramIndex: i, paramName: p, kind: 'sql-injection', cwe: 'CWE-89' });
          break;
        }
        // 2. Shell command exec using param (avoid matching RegExp.prototype.exec / sql.exec)
        if (new RegExp(`(?:(?<!\\.)\\b(?:exec|execSync)|child_process\\.exec(?:Sync)?)\\s*\\([^\\n]*\\b${pEsc}\\b`).test(body)) {
          sinks.set(fnName, { file: rel, line, paramIndex: i, paramName: p, kind: 'command-injection', cwe: 'CWE-78' });
          break;
        }
        // 3. Unvalidated SSRF fetch using param directly as URL
        if (new RegExp(`(?<!\\.)\\bfetch\\s*\\(\\s*${pEsc}\\b`).test(body)
          && !/ALLOWED_HOSTS|isPublicIp|assertPublic|allowlist/i.test(body)) {
          sinks.set(fnName, { file: rel, line, paramIndex: i, paramName: p, kind: 'ssrf', cwe: 'CWE-918' });
          break;
        }
        // 4. File read / path traversal using param without startsWith/basename guard
        if (new RegExp(`\\bfs\\.(?:readFile(?:Sync)?|createReadStream)\\s*\\([^\\n;]*\\b${pEsc}\\b`).test(body)
          && !/startsWith\s*\(|path\.basename\s*\(/i.test(body)) {
          sinks.set(fnName, { file: rel, line, paramIndex: i, paramName: p, kind: 'path-traversal', cwe: 'CWE-22' });
          break;
        }
        // 5. Unscoped DB lookup/delete by raw ID without tenant/owner filter
        if (new RegExp(`\\.(?:findUnique|findById|findByIdAndDelete|findByIdAndUpdate|delete)\\s*\\([^\\n;]*\\b${pEsc}\\b`).test(body)
          && !OWNERSHIP_FIELD_RE.test(body)) {
          sinks.set(fnName, { file: rel, line, paramIndex: i, paramName: p, kind: 'unscoped-idor', cwe: 'CWE-639', hops: 1 });
          break;
        }
      }
    }
  }

  // Multi-hop transitive taint propagation (up to 4 hops: A -> B -> C -> sink)
  for (let hop = 2; hop <= 4; hop++) {
    let added = 0;
    for (const [rel, { ext, txt }] of texts.entries()) {
      if (!JS_EXTS.has(ext)) continue;
      const fnRe = /export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]{1,180})\)\s*\{/g;
      for (const m of txt.matchAll(fnRe)) {
        const fnName = m[1];
        if (sinks.has(fnName) || fnName.length < 3) continue;
        const params = m[2].split(',').map(p => p.trim().replace(/^\{|\}$/g, '').split(/[=:]/)[0].trim()).filter(Boolean);
        const body = txt.slice(m.index + m[0].length, m.index + m[0].length + 1400);
        const line = lineOf(txt, m.index);
        for (const [sinkName, sink] of [...sinks.entries()]) {
          if (sinkName === fnName || !body.includes(sinkName)) continue;
          const callRe = new RegExp(`\\b${sinkName}\\s*\\(([^)\\n]{1,220})\\)`);
          const cm = callRe.exec(body);
          if (!cm) continue;
          const callArgs = cm[1].split(',').map(a => a.trim());
          const forwardedArg = callArgs[sink.paramIndex] || cm[1];
          for (let i = 0; i < params.length; i++) {
            const p = params[i];
            if (!/^[A-Za-z_$][A-Za-z0-9_$]{1,}$/.test(p)) continue;
            const pEsc = p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            if (new RegExp(`\\b${pEsc}\\b`).test(forwardedArg)) {
              if (sink.kind === 'unscoped-idor' && OWNERSHIP_FIELD_RE.test(body)) continue;
              sinks.set(fnName, {
                file: sink.file,
                line: sink.line,
                via: `${rel}:${line}`,
                paramIndex: i,
                paramName: p,
                kind: sink.kind,
                cwe: sink.cwe,
                hops: hop,
              });
              added++;
              break;
            }
          }
          if (sinks.has(fnName)) break;
        }
      }
    }
    if (added === 0) break;
  }
  return sinks;
}

/**
 * Repo-wide multi-file security analysis:
 *   1. Cross-file tainted call into exported dangerous sink (`sh-crossfile-taint-sink` / `sh-crossfile-idor`)
 *   2. Missing auth middleware on sensitive route when sibling routes enforce auth (`sh-unprotected-sensitive-route`)
 *   3. Check-then-act payment/balance/coupon race condition outside a transaction (`sh-toctou-payment-race`)
 */
export function scanCrossFile(texts) {
  const findings = [];
  const sinks = buildExportedSinkIndex(texts);

  // Track route auth coverage across the repository to catch sibling routes that forgot auth
  const routeFiles = [];
  let repoAuthRouteCount = 0;

  for (const [rel, { ext, txt }] of texts.entries()) {
    if (!ROUTE_EXTS.has(ext)) continue;
    const lines = txt.split('\n');

    // A. Cross-file tainted calls into exported helper sinks (JS/TS)
    if (JS_EXTS.has(ext) && sinks.size > 0) {
      // Collect imported symbol names from local relative modules
      const imported = new Set();
      for (const im of txt.matchAll(/import\s+\{([^}]+)\}\s+from\s+['"]\.[^'"]+['"]/g)) {
        for (const part of im[1].split(',')) {
          const localName = (part.split(/\s+as\s+/i)[1] || part).trim();
          const origName = part.split(/\s+as\s+/i)[0].trim();
          if (sinks.has(origName)) imported.add(localName);
        }
      }
      // Capture 1-hop tainted local variables from HTTP requests
      const tainted = new Set();
      for (const tm of txt.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[^;\n]*\b(?:req\.(?:query|body|params)|searchParams\.get\s*\()/g)) {
        if (tm[1].length >= 2) tainted.add(tm[1]);
      }
      for (const tm of txt.matchAll(/\b(?:const|let|var)\s*\{\s*([^}]+)\}\s*=\s*req\.(?:query|body|params)\b/g)) {
        for (const part of tm[1].split(',')) {
          const v = (part.split(':')[1] || part.split('=')[0] || '').trim();
          if (/^[A-Za-z_$][A-Za-z0-9_$]{1,}$/.test(v)) tainted.add(v);
        }
      }

      for (const [fnName, sink] of sinks.entries()) {
        if (sink.file === rel) continue;
        if (!imported.has(fnName) && !txt.includes(fnName)) continue;
        const callRe = new RegExp(`\\b${fnName}\\s*\\(([^)\\n]{1,220})\\)`, 'g');
        for (const cm of txt.matchAll(callRe)) {
          const rawArgs = cm[1].split(',').map(a => a.trim());
          const arg = rawArgs[sink.paramIndex] || cm[1];
          const isTainted = /\b(?:req\.(?:params|query|body)|searchParams\.get)\b/.test(arg)
            || [...tainted].some(v => new RegExp(`\\b${v}\\b`).test(arg));
          if (!isTainted) continue;

          // For IDOR, check whether caller checked ownership before calling
          if (sink.kind === 'unscoped-idor') {
            const preWin = txt.slice(Math.max(0, cm.index - 400), cm.index + 120);
            if (OWNERSHIP_FIELD_RE.test(preWin)) continue;
          }

          const line = lineOf(txt, cm.index);
          const isIdor = sink.kind === 'unscoped-idor';
          findings.push({
            file: rel,
            line,
            rule: isIdor ? 'sh-crossfile-idor' : 'sh-crossfile-taint-sink',
            severity: 'HIGH',
            cwe: sink.cwe,
            claim: isIdor
              ? `Cross-file IDOR: request-controlled ID passed to \`${fnName}()\` (${sink.file}:${sink.line}) without tenant/owner ownership check`
              : `Cross-file ${sink.kind}: request-controlled input flows into \`${fnName}()\` defined in ${sink.file}:${sink.line}`,
            evidence: (lines[line - 1] || '').trim().slice(0, 140),
            suggested_fix: isIdor
              ? `Pass the authenticated user/org ID into \`${fnName}()\` and scope the DB query by owner/tenant.`
              : `Validate/parameterize \`${sink.paramName}\` inside \`${fnName}()\` (${sink.file}:${sink.line}) before the ${sink.kind} sink.`,
            cross_file_sink: `${sink.file}:${sink.line}`,
          });
        }
      }
    }

    // B. Route inventory for sibling missing-auth detection (JS/TS Next.js/Express/Hono + Python FastAPI/Flask/Django + Go Gin/Echo/Fiber/net/http)
    const isNextRoute = JS_EXTS.has(ext) && /(^|\/)route\.[tj]sx?$/i.test(rel) && /export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b/.test(txt);
    const hasJsMutating = JS_EXTS.has(ext) && (/\b(?:app|router)\.(?:post|put|patch|delete)\s*\(/i.test(txt)
      || /export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)\b/.test(txt));
    const hasPyMutating = ext === '.py' && /@(?:app|router|bp|blueprint)\.(?:post|put|patch|delete)\s*\(|@api_view\s*\(\s*\[[^\]]*['"](?:POST|PUT|PATCH|DELETE)['"]/.test(txt);
    const hasGoMutating = ext === '.go' && /\.\s*(?:POST|PUT|PATCH|DELETE)\s*\(\s*["']\//.test(txt);
    if (isNextRoute || hasJsMutating || hasPyMutating || hasGoMutating) {
      const hasAuth = AUTH_SIGNAL_RE.test(txt);
      if (hasAuth) repoAuthRouteCount++;
      const isPublicAllow = /(^|\/)(?:health|healthz|ping|status|login|signin|signup|register|oauth|callback|public|waitlist|webhook)/i.test(rel);
      routeFiles.push({ rel, ext, txt, lines, hasAuth, isPublicAllow });
    }

    // C. Check-then-act payment / balance / coupon race condition outside DB transaction
    const hasBalanceCheck = /\b(?:balance|credits?|quota|remaining|redemptions?|usedCount|usesLeft)\s*(?:<|<=|>|>=|===?)/i.test(txt);
    const hasSeparateWrite = /await\s+[^\n;]{0,80}\.(?:update|decrement|increment|save|exec|run)\s*\(/i.test(txt);
    const hasTxGuard = /\$transaction|BEGIN\s+(?:IMMEDIATE|EXCLUSIVE|TRANSACTION)|FOR\s+UPDATE|atomic|serializable|WHERE[^\n;]*(?:balance|credits?|remaining)\s*>=/i.test(txt);
    if (hasBalanceCheck && hasSeparateWrite && !hasTxGuard) {
      const mChk = /\b(?:balance|credits?|quota|remaining|redemptions?|usedCount|usesLeft)\s*(?:<|<=|>|>=|===?)/i.exec(txt);
      if (mChk) {
        const win = txt.slice(mChk.index, Math.min(txt.length, mChk.index + 500));
        if (/await\s+[^\n;]{0,80}\.(?:update|decrement|increment|save|exec|run)\s*\(/i.test(win)) {
          const line = lineOf(txt, mChk.index);
          findings.push({
            file: rel,
            line,
            rule: 'sh-toctou-payment-race',
            severity: 'MEDIUM',
            cwe: 'CWE-362',
            claim: 'Non-atomic check-then-act on balance/credit/coupon outside a database transaction (race condition / double-spend risk)',
            evidence: (lines[line - 1] || '').trim().slice(0, 140),
            suggested_fix: 'Wrap the check and update in a serializable transaction (`$transaction` / `SELECT ... FOR UPDATE`) or use an atomic conditional update (`WHERE balance >= ?`).',
          });
        }
      }
    }
  }

  // Emit sibling missing-auth findings ONLY when the repo clearly uses auth middleware elsewhere (>=1 protected route)
  if (repoAuthRouteCount >= 1) {
    for (const rf of routeFiles) {
      if (rf.hasAuth || rf.isPublicAllow) continue;
      if (!SENSITIVE_OP_RE.test(rf.txt)) continue;
      // Strip Python triple-quoted docstrings before matching route registrations so docs like `app.post()` never trigger
      const codeForRoute = rf.rel.endsWith('.py') ? rf.txt.replace(/"""[\s\S]*?"""|'''[\s\S]*?'''/g, m => m.replace(/[^\n]/g, ' ')) : rf.txt;
      // Find first mutating route declaration line (must be actual code with non-empty path/handler, not backtick doc text)
      const mRoute = /(?:^\s*export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)\b|^\s*(?:app|router)\.(?:post|put|patch|delete)\s*\(\s*["'`\/]|^\s*@(?:app|router|bp|blueprint)\.(?:post|put|patch|delete)\s*\(\s*["'\/]|^\s*@api_view\s*\(|\.\s*(?:POST|PUT|PATCH|DELETE)\s*\(\s*["']\/)/im.exec(codeForRoute);
      if (!mRoute) continue;
      const line = lineOf(rf.txt, mRoute.index);
      findings.push({
        file: rf.rel,
        line,
        rule: 'sh-unprotected-sensitive-route',
        severity: 'HIGH',
        cwe: 'CWE-306',
        claim: `Mutating sensitive route has no visible auth/session check, while ${repoAuthRouteCount} sibling route(s) in this repo enforce authentication`,
        evidence: (rf.lines[line - 1] || '').trim().slice(0, 140),
        suggested_fix: 'Enforce the same authentication and authorization middleware used by sibling routes before performing state changes.',
      });
    }
  }

  return {
    findings,
    exported_sinks_indexed: sinks.size,
    route_files_audited: routeFiles.length,
    protected_routes_seen: repoAuthRouteCount,
  };
}
