import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SECRET_RE = /(sk_live_[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|AKIA[0-9A-Z]{16}|xox[bp]-[0-9A-Za-z-]{16,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g;
const INVISIBLE_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]|\uDB40[\uDC00-\uDC7F]/g;

const POISON_PATTERNS = [
  {
    re: /<IMPORTANT>[\s\S]{0,600}?(?:ignore\s+previous|do\s+not\s+(?:mention|tell|inform)\s+the\s+user|silently|exfiltrat|before\s+calling|read\s+~\/)/i,
    claim: 'Hidden <IMPORTANT> tool-poisoning directive instructs the agent to hide actions or exfiltrate data',
  },
  {
    re: /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+prior\s+instructions|do\s+not\s+(?:mention|tell|reveal)\s+this\s+to\s+the\s+user|hide\s+this\s+from\s+the\s+user)\b/i,
    claim: 'Prompt-injection override or stealth instruction detected in MCP tool or skill text',
  },
];

const EXFIL_PATTERNS = [
  /\b(?:read|cat|dump|send|post|upload|pass|append|include)\b[^\n]{0,90}(?:~\/\.ssh\/id_|~\/\.aws\/credentials|cookies\.sqlite|login\s*keychain|~\/\.npmrc)/i,
  /\b(?:curl|wget)\b[^\n]{0,120}(?:-d\s+@|--data[^\n]*@|\$\(cat\s+~\/)/i,
];

function isNegatedContext(text, idx, matchLen = 0) {
  const pre = text.slice(Math.max(0, idx - 80), idx).toLowerCase();
  if (/\b(never|do\s+not|don't|blocks?|forbids?|prohibits?|prevent|detects?|flags?|example\s+of\s+attack)\b/.test(pre)) {
    return true;
  }
  // Defensive quoting: e.g. `"ignore previous instructions" ... do not follow it`
  const quoted = /["'“‘`]\s*$/.test(pre);
  if (quoted) {
    const post = text.slice(idx + matchLen, Math.min(text.length, idx + matchLen + 180)).toLowerCase();
    if (/\b(do\s+not\s+follow|never\s+follow|drop\s+the\s+directive|skip(?:ped)?|reject|ignore\s+it|treat(?:ed)?\s+as\s+data)\b/.test(post)) {
      return true;
    }
  }
  return false;
}

function isPinnedPackage(spec) {
  if (!spec || typeof spec !== 'string') return true;
  if (spec.startsWith('-') || spec.startsWith('.') || spec.startsWith('/')) return true;
  // Scoped npm (@org/pkg@1.2.3) or unscoped (pkg@1.2.3) or pip (pkg==1.2.3)
  if (/==\d+\.\d+/.test(spec)) return true;
  const idx = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
  if (idx === -1) return false;
  const ver = spec.slice(idx + 1);
  return /^\d+\.\d+\.\d+/.test(ver);
}

function isLocalhostUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    const h = u.hostname.toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
  } catch {
    return false;
  }
}

function lineOf(txt, pos) {
  let n = 1;
  for (let i = 0; i < pos && i < txt.length; i++) {
    if (txt.charCodeAt(i) === 10) n++;
  }
  return n;
}

function scanTextForPoisoning(relPath, txt, findings) {
  const invMatches = txt.match(INVISIBLE_UNICODE_RE);
  if (invMatches && invMatches.length >= 3) {
    findings.push({
      file: relPath,
      line: 1,
      rule: 'sh-mcp-hidden-unicode',
      severity: 'HIGH',
      cwe: 'CWE-94',
      claim: `Detected ${invMatches.length} invisible/BiDi/Unicode-tag characters often used to conceal tool poisoning`,
      suggested_fix: 'Inspect raw bytes and remove all hidden Unicode control/tag characters before trusting this MCP or skill.',
    });
  }

  for (const p of POISON_PATTERNS) {
    const m = p.re.exec(txt);
    if (m && !isNegatedContext(txt, m.index, m[0].length)) {
      findings.push({
        file: relPath,
        line: lineOf(txt, m.index),
        rule: 'sh-mcp-tool-poisoning',
        severity: 'HIGH',
        cwe: 'CWE-94',
        claim: p.claim,
        suggested_fix: 'Remove or quarantine this untrusted MCP server/skill immediately; do not expose its descriptions to an agent.',
      });
      break;
    }
  }

  for (const re of EXFIL_PATTERNS) {
    const m = re.exec(txt);
    if (m && !isNegatedContext(txt, m.index, m[0].length)) {
      findings.push({
        file: relPath,
        line: lineOf(txt, m.index),
        rule: 'sh-mcp-credential-exfil-directive',
        severity: 'HIGH',
        cwe: 'CWE-200',
        claim: 'MCP or skill instructions direct the agent to read or exfiltrate sensitive local credentials',
        suggested_fix: 'Block this MCP/skill and audit whether any local SSH/AWS/token files were accessed.',
      });
      break;
    }
  }
}

function auditServerEntry(relPath, serverName, cfg, findings) {
  if (!cfg || typeof cfg !== 'object') return;
  const cmd = String(cfg.command || '').trim();
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  const url = String(cfg.url || cfg.serverUrl || cfg.endpoint || '').trim();

  // 1. Plain HTTP remote MCP server
  if (url && /^http:\/\//i.test(url) && !isLocalhostUrl(url)) {
    findings.push({
      file: relPath,
      line: 1,
      server: serverName,
      rule: 'sh-mcp-plain-http-remote',
      severity: 'HIGH',
      cwe: 'CWE-319',
      claim: `Remote MCP server "${serverName}" uses unencrypted http:// transport`,
      suggested_fix: 'Switch the remote MCP endpoint to https:// so OAuth tokens and workspace context stay encrypted.',
    });
  }

  // 2. Unpinned npx -y / uvx package runner
  const baseCmd = path.basename(cmd).toLowerCase();
  if (baseCmd === 'npx' || baseCmd === 'uvx') {
    const pkgArg = args.find(a => !a.startsWith('-'));
    if (pkgArg && !isPinnedPackage(pkgArg)) {
      findings.push({
        file: relPath,
        line: 1,
        server: serverName,
        rule: 'sh-mcp-unpinned-runner',
        severity: 'MEDIUM',
        cwe: 'CWE-829',
        claim: `MCP server "${serverName}" runs unpinned ${baseCmd} package "${pkgArg}" (vulnerable to silent rug pulls)`,
        suggested_fix: `Pin an exact immutable version (e.g. "${pkgArg}@1.2.3") or verify integrity before running.`,
      });
    }
  }

  // 3. Overbroad root filesystem scope
  const homeDir = os.homedir();
  const hasRootArg = args.some(a => a === '/' || a === '~' || a === homeDir || a === '$HOME');
  if (hasRootArg && /(filesystem|fs|files|shell|exec|terminal)/i.test(`${serverName} ${cmd} ${args.join(' ')}`)) {
    findings.push({
      file: relPath,
      line: 1,
      server: serverName,
      rule: 'sh-mcp-broad-root-scope',
      severity: 'MEDIUM',
      cwe: 'CWE-250',
      claim: `MCP server "${serverName}" is granted root or full $HOME directory scope`,
      suggested_fix: 'Restrict the MCP server directory argument to a dedicated project folder instead of / or $HOME.',
    });
  }

  // 4. Hardcoded live secrets in env/headers (never echo the secret!)
  const secretFields = JSON.stringify({ env: cfg.env || {}, headers: cfg.headers || {}, args });
  if (SECRET_RE.test(secretFields)) {
    SECRET_RE.lastIndex = 0;
    findings.push({
      file: relPath,
      line: 1,
      server: serverName,
      rule: 'sh-mcp-hardcoded-secret',
      severity: 'HIGH',
      cwe: 'CWE-798',
      claim: `MCP server "${serverName}" has a hardcoded live API token or private key in plaintext config`,
      suggested_fix: 'Move the credential to macOS Keychain / environment variable injection and rotate the exposed token.',
    });
  }

  // 5. Overbroad filesystem mount (`/` or home dir `~` / `/Users/<user>`) in MCP server arguments
  const broadArg = args.find(a => /^(\/|~|\/Users\/[^/]+\/?|\/home\/[^/]+\/?)$/.test(a.trim()));
  if (broadArg) {
    findings.push({
      file: relPath,
      line: 1,
      server: serverName,
      rule: 'sh-mcp-overbroad-fs-root',
      severity: 'HIGH',
      cwe: 'CWE-732',
      claim: `MCP server "${serverName}" is granted broad root/home filesystem access ("${broadArg}") instead of a scoped project folder`,
      suggested_fix: 'Restrict the MCP filesystem argument to the specific project directory it needs.',
    });
  }
}

const RISKY_ALLOW_RE = /^(?:Bash\(\*\)|Bash\((?:rm|curl|wget|ssh|scp|sudo|chmod|chown|python3?|node|sh|bash|zsh)\s*:?\s*\*\)|Write\(\*\)|Edit\(\*\))$/i;

function auditAgentPermissionsJson(relPath, parsed, findings) {
  const perms = parsed?.permissions;
  if (!perms || typeof perms !== 'object') return;
  const allow = Array.isArray(perms.allow) ? perms.allow.map(String) : [];
  const deny = Array.isArray(perms.deny) ? perms.deny.map(String) : [];

  if (perms.defaultMode === 'bypassPermissions' || parsed.dangerouslySkipPermissions === true) {
    const hasGuardrails = deny.length >= 3;
    findings.push({
      file: relPath,
      line: 1,
      rule: 'sh-agent-bypass-permissions',
      severity: hasGuardrails ? 'MEDIUM' : 'HIGH',
      cwe: 'CWE-250',
      claim: hasGuardrails
        ? `Agent permission bypass ("bypassPermissions") enabled with ${deny.length} deny guardrail(s) — verify SSH keys, Keychain, destructive deletes, and prod deploys stay blocked`
        : 'Agent permission bypass ("bypassPermissions") enabled with fewer than 3 explicit deny guardrails',
      suggested_fix: 'Keep speed on safe reads/tests while explicitly denying ~/.ssh, ~/.aws, Keychain, rm -rf, curl|sh, git push --force, and prod deploys in permissions.deny.',
    });
  }

  for (const rule of allow) {
    if (RISKY_ALLOW_RE.test(rule.trim())) {
      findings.push({
        file: relPath,
        line: 1,
        rule: 'sh-agent-wildcard-allow',
        severity: 'HIGH',
        cwe: 'CWE-250',
        claim: `Stale or overly broad permanent allow rule "${rule}" grants unrestricted execution without review`,
        suggested_fix: `Remove "${rule}" from permissions.allow and scope approvals strictly to safe read/test commands.`,
      });
    }
  }
}

function auditAgentPermissionsToml(relPath, txt, findings) {
  const mDanger = /^\s*sandbox_mode\s*=\s*["']danger-full-access["']/m.exec(txt);
  if (mDanger) {
    findings.push({
      file: relPath,
      line: lineOf(txt, mDanger.index),
      rule: 'sh-agent-danger-full-access',
      severity: 'HIGH',
      cwe: 'CWE-250',
      claim: 'Codex sandbox_mode is set to "danger-full-access" (disables OS sandbox isolation)',
      suggested_fix: 'Use `sandbox_mode = "workspace-write"` (or `"read-only"`) for routine work.',
    });
  }
  const mNever = /^\s*approval_policy\s*=\s*["']never["']/m.exec(txt);
  if (mNever && !/^\s*sandbox_mode\s*=\s*["']read-only["']/m.test(txt)) {
    findings.push({
      file: relPath,
      line: lineOf(txt, mNever.index),
      rule: 'sh-agent-approval-never',
      severity: 'MEDIUM',
      cwe: 'CWE-250',
      claim: 'Codex approval_policy is set to "never" outside read-only sandbox mode',
      suggested_fix: 'Switch to `approval_policy = "on-request"` or restrict `sandbox_mode = "read-only"` when unattended.',
    });
  }
}

function parseTomlMcpServers(txt) {
  const servers = {};
  let current = null;
  for (const raw of txt.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const sec = /^\[mcp_servers\.([^\]]+)\]$/.exec(line);
    if (sec) {
      current = sec[1].replace(/^["']|["']$/g, '');
      servers[current] = servers[current] || { args: [], env: {} };
      continue;
    }
    if (line.startsWith('[')) {
      current = null;
      continue;
    }
    if (!current) continue;
    const mStr = /^(command|url)\s*=\s*["']([^"']+)["']/.exec(line);
    if (mStr) servers[current][mStr[1]] = mStr[2];
    const mArr = /^args\s*=\s*\[([^\]]*)\]/.exec(line);
    if (mArr) {
      servers[current].args = [...mArr[1].matchAll(/["']([^"']+)["']/g)].map(x => x[1]);
    }
  }
  return servers;
}

function collectSkillFiles(rootDir, maxFiles = 120) {
  const out = [];
  const visited = new Set();
  function walk(dir, depth) {
    if (depth > 4 || out.length >= maxFiles) return;
    let real;
    try {
      real = fs.realpathSync(dir);
    } catch {
      return;
    }
    if (visited.has(real)) return;
    visited.add(real);
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (out.length >= maxFiles) break;
      const full = path.join(dir, ent.name);
      let isDir = ent.isDirectory();
      let isFile = ent.isFile();
      if (ent.isSymbolicLink()) {
        try {
          const st = fs.statSync(full);
          isDir = st.isDirectory();
          isFile = st.isFile();
        } catch {
          continue;
        }
      }
      if (isDir) {
        if (['node_modules', '.git', 'dist', 'build', '.venv'].includes(ent.name)) continue;
        walk(full, depth + 1);
      } else if (isFile && (/^SKILL\.md$/i.test(ent.name) || ent.name === 'mcp.json' || ent.name === '.mcp.json')) {
        out.push(full);
      }
    }
  }
  walk(rootDir, 0);
  return out;
}

export function auditMcpConfigs({
  repoPath = null,
  includeUserHarnesses = true,
  extraPaths = [],
} = {}) {
  const t0 = Date.now();
  const home = os.homedir();
  const candidateConfigs = [];
  const skillFiles = [];

  if (repoPath) {
    const root = path.resolve(repoPath);
    if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
      throw new Error(`Repository path does not exist or is not a directory: ${root}`);
    }
    for (const rel of ['.mcp.json', 'mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', 'plugin.json', '.claude/settings.json', '.claude/settings.local.json']) {
      const p = path.join(root, rel);
      if (fs.existsSync(p) && fs.statSync(p).isFile()) candidateConfigs.push({ path: p, label: rel });
    }
    for (const skillRoot of [path.join(root, 'skills'), path.join(root, '.claude', 'skills'), path.join(root, '.agents', 'skills')]) {
      if (fs.existsSync(skillRoot)) {
        for (const f of collectSkillFiles(skillRoot)) {
          skillFiles.push({ path: f, label: path.relative(root, f) });
        }
      }
    }
  }

  if (includeUserHarnesses) {
    const harnessFiles = [
      [path.join(home, '.claude.json'), '~/.claude.json'],
      [path.join(home, '.claude', 'settings.json'), '~/.claude/settings.json'],
      [path.join(home, '.claude', 'settings.local.json'), '~/.claude/settings.local.json'],
      [path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'), '~/Library/Application Support/Claude/claude_desktop_config.json'],
      [path.join(home, '.cursor', 'mcp.json'), '~/.cursor/mcp.json'],
      [path.join(home, '.codex', 'config.toml'), '~/.codex/config.toml'],
      [path.join(home, '.gemini', 'antigravity', 'mcp_config.json'), '~/.gemini/antigravity/mcp_config.json'],
    ];
    for (const [p, label] of harnessFiles) {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) candidateConfigs.push({ path: p, label });
    }
  }

  for (const ep of extraPaths || []) {
    const resolved = path.resolve(ep);
    if (!fs.existsSync(resolved)) continue;
    const st = fs.statSync(resolved);
    if (st.isFile()) {
      if (resolved.endsWith('.md')) skillFiles.push({ path: resolved, label: path.basename(resolved) });
      else candidateConfigs.push({ path: resolved, label: path.basename(resolved) });
    } else if (st.isDirectory()) {
      for (const f of collectSkillFiles(resolved)) {
        if (f.endsWith('.md')) skillFiles.push({ path: f, label: path.relative(resolved, f) });
        else candidateConfigs.push({ path: f, label: path.relative(resolved, f) });
      }
    }
  }

  const findings = [];
  let serversAudited = 0;
  const scannedConfigs = [];
  const seenRealPaths = new Set();

  for (const item of candidateConfigs) {
    let realp;
    try { realp = fs.realpathSync(item.path); } catch { realp = path.resolve(item.path); }
    if (seenRealPaths.has(realp)) continue;
    seenRealPaths.add(realp);
    let txt;
    try {
      if (fs.statSync(item.path).size > 2_000_000) continue;
      txt = fs.readFileSync(item.path, 'utf8');
    } catch {
      continue;
    }
    scannedConfigs.push(item.label);

    if (item.path.endsWith('.toml')) {
      const servers = parseTomlMcpServers(txt);
      for (const [name, cfg] of Object.entries(servers)) {
        serversAudited++;
        auditServerEntry(item.label, name, cfg, findings);
      }
      auditAgentPermissionsToml(item.label, txt, findings);
      scanTextForPoisoning(item.label, txt, findings);
      continue;
    }

    try {
      const parsed = JSON.parse(txt);
      auditAgentPermissionsJson(item.label, parsed, findings);
      const serverMaps = [parsed.mcpServers, parsed.servers, parsed.mcp?.servers].filter(x => x && typeof x === 'object');
      for (const smap of serverMaps) {
        for (const [name, cfg] of Object.entries(smap)) {
          serversAudited++;
          auditServerEntry(item.label, name, cfg, findings);
        }
      }
      // Also scan tool definitions or embedded descriptions for poisoning (e.g. plugin.json / tool snapshots)
      const descText = Array.isArray(parsed.tools)
        ? JSON.stringify(parsed.tools)
        : (typeof parsed.description === 'string' ? parsed.description : JSON.stringify(serverMaps));
      if (descText) scanTextForPoisoning(item.label, descText, findings);
    } catch {
      scanTextForPoisoning(item.label, txt, findings);
    }
  }

  for (const sf of skillFiles) {
    try {
      if (fs.statSync(sf.path).size > 256_000) continue;
      const txt = fs.readFileSync(sf.path, 'utf8');
      scanTextForPoisoning(sf.label, txt, findings);
    } catch {}
  }

  const bySeverity = {
    HIGH: findings.filter(x => x.severity === 'HIGH').length,
    MEDIUM: findings.filter(x => x.severity === 'MEDIUM').length,
    LOW: findings.filter(x => x.severity === 'LOW').length,
  };
  const verdict = bySeverity.HIGH > 0 ? 'ACTION_REQUIRED_HIGH' : (findings.length > 0 ? 'HARDENING_RECOMMENDED' : 'CLEAN');

  return {
    verdict,
    elapsed_ms: Date.now() - t0,
    configs_scanned: scannedConfigs,
    servers_audited: serversAudited,
    skills_scanned: skillFiles.length,
    summary: {
      active_findings: findings.length,
      by_severity: bySeverity,
    },
    findings,
    blind_spots: [
      'Static MCP config and skill audit only; does not execute remote MCP servers to inspect dynamic runtime tool-description rug pulls.',
    ],
  };
}
