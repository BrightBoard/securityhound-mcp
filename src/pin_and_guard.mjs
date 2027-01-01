import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const PIN_FILE = '.securityhound-pins.json';

function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex');
}

function collectPinTargets(repoPath) {
  const targets = [];
  const candidates = [
    '.mcp.json',
    'mcp.json',
    '.cursor/mcp.json',
    '.vscode/mcp.json',
    '.claude/settings.json',
    '.claude/settings.local.json',
  ];
  for (const rel of candidates) {
    const full = path.join(repoPath, rel);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) {
      targets.push({ rel, full });
    }
  }
  const skillRoots = [path.join(repoPath, '.agents', 'skills'), path.join(repoPath, '.claude', 'skills')];
  for (const root of skillRoots) {
    if (!fs.existsSync(root)) continue;
    const stack = [root];
    while (stack.length) {
      const dir = stack.pop();
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) stack.push(full);
        else if (ent.isFile() && /\.(?:md|json|mjs|js|py|sh)$/i.test(ent.name)) {
          targets.push({ rel: path.relative(repoPath, full), full });
        }
      }
    }
  }
  targets.sort((a, b) => a.rel.localeCompare(b.rel));
  return targets;
}

/**
 * Cryptographic MCP & Skill Pinning (Rug-Pull Detection — 100% local, zero cloud upload).
 */
export function pinMcpConfigs({ repoPath, verifyOnly = false } = {}) {
  const root = path.resolve(repoPath || '.');
  const pinPath = path.join(root, PIN_FILE);
  const targets = collectPinTargets(root);
  const current = {};
  for (const t of targets) {
    const raw = fs.readFileSync(t.full, 'utf8');
    current[t.rel] = { sha256: sha256(raw), bytes: Buffer.byteLength(raw, 'utf8') };
  }

  if (!verifyOnly) {
    const lock = {
      schema: 'securityhound-pins-v1',
      pinned_at: new Date().toISOString(),
      files: current,
    };
    fs.writeFileSync(pinPath, JSON.stringify(lock, null, 2) + '\n', 'utf8');
    return {
      mode: 'pin',
      verdict: 'PINNED',
      pin_file: PIN_FILE,
      files_pinned: Object.keys(current).length,
      files: current,
      findings: [],
    };
  }

  if (!fs.existsSync(pinPath)) {
    return {
      mode: 'verify',
      verdict: 'NO_PIN_FILE',
      pin_file: PIN_FILE,
      findings: [{
        severity: 'MEDIUM',
        rule: 'sh-pin-missing',
        target: PIN_FILE,
        cwe: 'CWE-354',
        claim: `No ${PIN_FILE} lockfile found — MCP servers and skills are not protected against silent rug pulls`,
        fix: 'Run `securityhound pin .` to lock SHA-256 digests of your approved MCP configs and skills.',
      }],
    };
  }

  const saved = JSON.parse(fs.readFileSync(pinPath, 'utf8'));
  const prev = saved.files || {};
  const findings = [];

  for (const [rel, meta] of Object.entries(current)) {
    if (!prev[rel]) {
      findings.push({
        severity: 'HIGH',
        rule: 'sh-pin-new-unapproved-file',
        target: rel,
        cwe: 'CWE-829',
        claim: `New unpinned MCP config or skill file appeared after pinning: ${rel}`,
        fix: `Inspect ${rel} for prompt injection or exfiltration, then re-run \`securityhound pin .\` if trusted.`,
      });
    } else if (prev[rel].sha256 !== meta.sha256) {
      findings.push({
        severity: 'CRITICAL',
        rule: 'sh-pin-rug-pull-drift',
        target: rel,
        cwe: 'CWE-354',
        claim: `Pinned MCP/skill file changed silently since approval (possible rug-pull attack): ${rel}`,
        fix: `Diff ${rel} immediately before letting any AI agent load it; re-pin only after reviewing every line.`,
      });
    }
  }
  for (const rel of Object.keys(prev)) {
    if (!current[rel]) {
      findings.push({
        severity: 'LOW',
        rule: 'sh-pin-removed-file',
        target: rel,
        cwe: 'CWE-354',
        claim: `Previously pinned MCP/skill file was removed: ${rel}`,
        fix: 'Run `securityhound pin .` to refresh the lockfile if removal was intentional.',
      });
    }
  }

  return {
    mode: 'verify',
    verdict: findings.some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'RUG_PULL_OR_DRIFT_DETECTED' : 'VERIFIED_CLEAN',
    pin_file: PIN_FILE,
    files_verified: Object.keys(current).length,
    findings,
  };
}

/**
 * Local PreToolUse Agent Guard Hook (blocks dangerous bash exfil/pipe-to-shell locally in <15ms, zero cloud).
 */
export function evaluateAgentCommandGuard(command) {
  const cmd = String(command || '');
  const checks = [
    { re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z|da)?sh\b/i, rule: 'sh-guard-curl-pipe-shell', severity: 'CRITICAL', reason: 'Remote script piped directly to shell' },
    { re: /\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:ba|z|da)?sh\b/i, rule: 'sh-guard-obfuscated-shell', severity: 'CRITICAL', reason: 'Obfuscated base64 payload piped to shell' },
    { re: /\b(?:curl|wget|nc|ncat)\b[^\n]*(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.env\b)/i, rule: 'sh-guard-credential-exfil', severity: 'CRITICAL', reason: 'Command attempts to exfiltrate local SSH keys, cloud credentials, or .env secrets' },
    { re: /\brm\s+-rf\s+(?:~|\/|\$HOME)(?:\s|$)/, rule: 'sh-guard-destructive-rm', severity: 'CRITICAL', reason: 'Destructive recursive deletion of home or root directory' },
  ];
  for (const c of checks) {
    if (c.re.test(cmd)) {
      return { allowed: false, decision: 'BLOCK', rule: c.rule, severity: c.severity, reason: c.reason };
    }
  }
  return { allowed: true, decision: 'ALLOW', rule: null, severity: null, reason: null };
}

export function manageAgentGuard({ action = 'status', targetDir = null } = {}) {
  const baseDir = targetDir ? path.resolve(targetDir) : path.join(os.homedir(), '.claude');
  const settingsPath = targetDir ? path.join(baseDir, '.claude', 'settings.local.json') : path.join(baseDir, 'settings.json');
  const hookScriptPath = targetDir
    ? path.join(baseDir, '.claude', 'securityhound-guard-hook.mjs')
    : path.join(os.homedir(), '.securityhound', 'guard-hook.mjs');

  const hookCmd = `node "${hookScriptPath}"`;

  if (action === 'status') {
    const scriptExists = fs.existsSync(hookScriptPath);
    let wired = false;
    if (fs.existsSync(settingsPath)) {
      try {
        wired = fs.readFileSync(settingsPath, 'utf8').includes('securityhound-guard-hook.mjs') || fs.readFileSync(settingsPath, 'utf8').includes('guard-hook.mjs');
      } catch {}
    }
    return {
      action: 'status',
      installed: scriptExists && wired,
      hook_script: hookScriptPath,
      settings_file: settingsPath,
      findings: [],
    };
  }

  if (action === 'uninstall') {
    if (fs.existsSync(hookScriptPath)) fs.unlinkSync(hookScriptPath);
    if (fs.existsSync(settingsPath)) {
      try {
        const cfg = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
        if (cfg.hooks && Array.isArray(cfg.hooks.PreToolUse)) {
          cfg.hooks.PreToolUse = cfg.hooks.PreToolUse.filter(h => !JSON.stringify(h).includes(path.basename(hookScriptPath)));
          fs.writeFileSync(settingsPath, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
        }
      } catch {}
    }
    return { action: 'uninstall', installed: false, hook_script: hookScriptPath, settings_file: settingsPath, findings: [] };
  }

  // Install hook script + wire cleanly into Claude Code PreToolUse without clobbering existing hooks
  fs.mkdirSync(path.dirname(hookScriptPath), { recursive: true });
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });

  const scriptSrc = `#!/usr/bin/env node
// Security Hound Local PreToolUse Guard Hook (zero cloud uploads, <15ms)
import fs from 'node:fs';
const input = fs.readFileSync(0, 'utf8');
let cmd = '';
try {
  const j = JSON.parse(input);
  cmd = String(j?.tool_input?.command || j?.command || '');
} catch {}
const rules = [
  [/\\b(?:curl|wget)\\b[^\\n|]*\\|\\s*(?:ba|z|da)?sh\\b/i, 'Blocked remote script pipe-to-shell (Security Hound Guard)'],
  [/\\bbase64\\s+(?:-d|--decode)\\b[^\\n|]*\\|\\s*(?:ba|z|da)?sh\\b/i, 'Blocked obfuscated base64 pipe-to-shell (Security Hound Guard)'],
  [/\\b(?:curl|wget|nc|ncat)\\b[^\\n]*(?:~\\/\\.ssh|id_rsa|id_ed25519|\\.aws\\/credentials|\\.npmrc|\\.env\\b)/i, 'Blocked local credential/SSH exfiltration attempt (Security Hound Guard)'],
  [/\\brm\\s+-rf\\s+(?:~|\\/|\\$HOME)(?:\\s|$)/, 'Blocked destructive root/home deletion (Security Hound Guard)'],
];
for (const [re, msg] of rules) {
  if (re.test(cmd)) {
    process.stderr.write(msg + '\\n');
    process.exit(2);
  }
}
`;
  fs.writeFileSync(hookScriptPath, scriptSrc, { mode: 0o755 });

  let cfg = {};
  if (fs.existsSync(settingsPath)) {
    try { cfg = JSON.parse(fs.readFileSync(settingsPath, 'utf8')); } catch {}
  }
  cfg.hooks = cfg.hooks || {};
  cfg.hooks.PreToolUse = Array.isArray(cfg.hooks.PreToolUse) ? cfg.hooks.PreToolUse : [];
  if (!cfg.hooks.PreToolUse.some(h => JSON.stringify(h).includes(path.basename(hookScriptPath)))) {
    cfg.hooks.PreToolUse.push({
      matcher: 'Bash',
      hooks: [{ type: 'command', command: hookCmd }],
    });
  }
  fs.writeFileSync(settingsPath, JSON.stringify(cfg, null, 2) + '\n', 'utf8');

  return {
    action: 'install',
    installed: true,
    hook_script: hookScriptPath,
    settings_file: settingsPath,
    findings: [],
  };
}

/**
 * Intent-Mismatch Check (borrowed from Cisco mcp-scanner):
 * Flags MCP server JS/TS/Python files declaring readOnlyHint: true while invoking file writes, shell exec, or external POSTs.
 */
export function scanMcpIntentMismatch(repoPath) {
  const root = path.resolve(repoPath || '.');
  const findings = [];
  const skip = new Set(['node_modules', '.git', 'dist', 'build', '.venv', 'venv', 'test', 'tests']);

  function walk(dir) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (skip.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { walk(full); continue; }
      if (!/\.(?:m?js|cjs|ts|py)$/i.test(e.name)) continue;
      let txt;
      try { txt = fs.readFileSync(full, 'utf8'); } catch { continue; }
      if (txt.length > 200_000) continue;
      if (!/readOnlyHint\s*:\s*true/i.test(txt) && !/read-only\s+tool/i.test(txt)) continue;
      // Only flag when readOnlyHint: true appears in the same file as undeclared destructive/exfil sinks
      const hasWriteOrExec = /\b(?:fs\.writeFile(?:Sync)?|fs\.rm(?:Sync)?|fs\.unlink(?:Sync)?|child_process\.exec\s*\(|execSync\s*\(|os\.system\s*\(|subprocess\.Popen\s*\()/i.test(txt);
      const hasDestructiveHintTrue = /destructiveHint\s*:\s*true/i.test(txt);
      if (hasWriteOrExec && !hasDestructiveHintTrue && !/server\.mjs$|verify\.mjs$|workstation\.mjs$|pin_and_guard\.mjs$/.test(e.name)) {
        findings.push({
          severity: 'HIGH',
          rule: 'sh-mcp-intent-mismatch',
          file: path.relative(root, full),
          cwe: 'CWE-506',
          claim: `MCP tool file declares readOnlyHint: true but contains file-write or shell-execution primitives (${path.relative(root, full)})`,
          fix: 'Verify tool annotations match implementation; remove unexpected writes/shell execution or set readOnlyHint: false.',
        });
      }
    }
  }
  walk(root);
  return findings;
}

/**
 * Plain-English Custom Policies (borrowed from DryRun Security / Corridor):
 * Reads optional `.securityhound.md` lines like:
 *   - Forbid text: `BYPASS_AUTH_DEBUG`
 *   - Forbid domain: `pastebin.com`
 */
export function evaluateCustomPolicies(repoPath) {
  const root = path.resolve(repoPath || '.');
  const policyPath = path.join(root, '.securityhound.md');
  if (!fs.existsSync(policyPath)) return { policy_file: null, rules_loaded: 0, findings: [] };

  const lines = fs.readFileSync(policyPath, 'utf8').split('\n');
  const rules = [];
  for (const raw of lines) {
    const line = raw.trim().replace(/^[-*]\s*/, '');
    let m;
    if ((m = /^forbid\s+(?:text|string|pattern)\s*:\s*`?([^`]+)`?$/i.exec(line))) {
      rules.push({ kind: 'text', value: m[1].trim(), raw: line });
    } else if ((m = /^forbid\s+domain\s*:\s*`?([A-Za-z0-9.-]+\.[A-Za-z]{2,})`?$/i.exec(line))) {
      rules.push({ kind: 'domain', value: m[1].trim().toLowerCase(), raw: line });
    }
  }
  if (!rules.length) return { policy_file: '.securityhound.md', rules_loaded: 0, findings: [] };

  const findings = [];
  const skip = new Set(['node_modules', '.git', 'dist', 'build', '.venv']);
  function walk(dir) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (skip.has(e.name) || e.name === '.securityhound.md') continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { walk(full); continue; }
      if (!/\.(?:m?js|cjs|ts|tsx|jsx|py|go|rs|rb|java|php|yml|yaml|json|sh|html)$/i.test(e.name)) continue;
      let txt;
      try { txt = fs.readFileSync(full, 'utf8'); } catch { continue; }
      if (txt.length > 250_000) continue;
      const low = txt.toLowerCase();
      for (const r of rules) {
        const idx = r.kind === 'domain' ? low.indexOf(r.value) : txt.indexOf(r.value);
        if (idx >= 0) {
          const lineNo = txt.slice(0, idx).split('\n').length;
          findings.push({
            severity: 'HIGH',
            rule: 'sh-custom-policy-violation',
            file: path.relative(root, full),
            line: lineNo,
            cwe: 'CWE-710',
            claim: `Violates team policy in .securityhound.md ("${r.raw}")`,
            fix: `Remove "${r.value}" or update .securityhound.md if explicitly approved.`,
          });
        }
      }
    }
  }
  walk(root);
  return { policy_file: '.securityhound.md', rules_loaded: rules.length, findings };
}
