import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const SENSITIVE_FILES = [
  { rel: '.npmrc', label: 'npm auth config', tokenRe: /_authToken\s*=|_auth\s*=/i, severity: 'HIGH' },
  { rel: '.aws/credentials', label: 'AWS static credentials', tokenRe: /aws_secret_access_key\s*=/i, severity: 'HIGH' },
  { rel: '.netrc', label: 'netrc plaintext credentials', tokenRe: /\bpassword\s+\S+/i, severity: 'HIGH' },
  { rel: '.pypirc', label: 'PyPI plaintext credentials', tokenRe: /\bpassword\s*[:=]\s*\S+/i, severity: 'HIGH' },
  { rel: '.git-credentials', label: 'Git plaintext credentials', tokenRe: /https?:\/\/[^:\s]+:[^@\s]+@/i, severity: 'HIGH' },
  { rel: '.docker/config.json', label: 'Docker registry auth', tokenRe: /"auth"\s*:\s*"[A-Za-z0-9+/=]{8,}"/, severity: 'MEDIUM' },
  { rel: '.config/gh/hosts.yml', label: 'GitHub CLI hosts config', tokenRe: /oauth_token\s*:\s*\S+/i, severity: 'HIGH' },
  { rel: '.env', label: 'Home directory .env file', tokenRe: /(?:SECRET|TOKEN|KEY|PASSWORD)\s*=\s*\S+/i, severity: 'HIGH' },
];

const SYSTEM_LISTEN_ALLOWLIST = new Set([
  'controlce', 'rapportd', 'sharingd', 'airplayxp', 'AirPlay', 'mDNSResponder', 'launchd',
  'cupsd', 'systemd-r', 'avahi-dae', 'tailscale', 'Tailscale',
]);

function safeExec(bin, args, timeout = 3000) {
  try {
    return execFileSync(bin, args, { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch (err) {
    return String(err?.stdout || err?.stderr || '').trim();
  }
}

export function isOpenSshPrivateKeyUnencrypted(rawText) {
  if (!rawText) return false;
  if (/BEGIN (?:RSA|EC|DSA) PRIVATE KEY/.test(rawText)) {
    return !/ENCRYPTED|Proc-Type:\s*4,ENCRYPTED/i.test(rawText);
  }
  const hdr = '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----';
  const ftr = '-----END ' + 'OPENSSH PRIVATE KEY-----';
  const sIdx = rawText.indexOf(hdr);
  const eIdx = sIdx >= 0 ? rawText.indexOf(ftr, sIdx + hdr.length) : -1;
  if (sIdx < 0 || eIdx < 0) return false;
  try {
    const buf = Buffer.from(rawText.slice(sIdx + hdr.length, eIdx).replace(/\s+/g, ''), 'base64');
    // OpenSSH key v1 header: "openssh-key-v1\0" (15 bytes), uint32 cipherlen, ciphername
    const magic = 'openssh-key-v1\0';
    if (!buf.subarray(0, magic.length).equals(Buffer.from(magic))) return false;
    const len = buf.readUInt32BE(magic.length);
    const cipher = buf.subarray(magic.length + 4, magic.length + 4 + len).toString('utf8');
    return cipher === 'none';
  } catch {
    return false;
  }
}

export function auditWorkstation({
  homeDir = os.homedir(),
  checkNetwork = true,
  checkOsPosture = true,
} = {}) {
  const t0 = Date.now();
  const findings = [];
  const checked = [];
  const osPosture = {};
  const exposedListeners = [];
  let credFilesChecked = 0;
  let sshKeysChecked = 0;

  // 1. Plaintext credential files & loose permissions (NEVER prints or stores secret values)
  for (const item of SENSITIVE_FILES) {
    const full = path.join(homeDir, item.rel);
    if (!fs.existsSync(full)) continue;
    let st;
    try {
      st = fs.statSync(full);
    } catch {
      continue;
    }
    if (!st.isFile()) continue;
    credFilesChecked++;
    const mode = st.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      findings.push({
        severity: 'HIGH',
        rule: 'sh-ws-loose-credential-perms',
        target: `~/${item.rel}`,
        cwe: 'CWE-732',
        claim: `${item.label} (~/${item.rel}) has loose file permissions (0${mode.toString(8)}) readable by other local users`,
        fix: `Run \`chmod 600 ~/${item.rel}\` so only your user can read it.`,
      });
    }
    try {
      const content = fs.readFileSync(full, 'utf8').slice(0, 65_536);
      if (item.tokenRe.test(content)) {
        findings.push({
          severity: item.severity,
          rule: 'sh-ws-plaintext-token-on-disk',
          target: `~/${item.rel}`,
          cwe: 'CWE-312',
          claim: `${item.label} (~/${item.rel}) stores a plaintext credential or token on disk (prime infostealer target)`,
          fix: `Move credentials to OS Keychain / short-lived OIDC / Trusted Publishing and remove the plaintext token from ~/${item.rel}.`,
        });
      }
    } catch {}
  }
  checked.push(`Sensitive credential files (${credFilesChecked} present on disk, permissions & plaintext-token check)`);

  // 2. SSH private keys (permissions + unencrypted passphrase check)
  const sshDir = path.join(homeDir, '.ssh');
  if (fs.existsSync(sshDir)) {
    try {
      const dirMode = fs.statSync(sshDir).mode & 0o777;
      if ((dirMode & 0o077) !== 0) {
        findings.push({
          severity: 'HIGH',
          rule: 'sh-ws-ssh-dir-perms',
          target: '~/.ssh',
          cwe: 'CWE-732',
          claim: `~/.ssh directory has overly permissive mode (0${dirMode.toString(8)})`,
          fix: 'Run `chmod 700 ~/.ssh`.',
        });
      }
      for (const entry of fs.readdirSync(sshDir)) {
        if (entry.endsWith('.pub') || entry === 'known_hosts' || entry === 'known_hosts.old' || entry === 'config' || entry === 'authorized_keys') continue;
        const full = path.join(sshDir, entry);
        let st;
        try { st = fs.statSync(full); } catch { continue; }
        if (!st.isFile() || st.size > 32_768) continue;
        let head = '';
        try { head = fs.readFileSync(full, 'utf8'); } catch { continue; }
        if (!/BEGIN [A-Z ]*PRIVATE KEY/.test(head)) continue;
        sshKeysChecked++;
        const mode = st.mode & 0o777;
        if ((mode & 0o077) !== 0) {
          findings.push({
            severity: 'HIGH',
            rule: 'sh-ws-ssh-key-perms',
            target: `~/.ssh/${entry}`,
            cwe: 'CWE-732',
            claim: `SSH private key ~/.ssh/${entry} has loose permissions (0${mode.toString(8)})`,
            fix: `Run \`chmod 600 ~/.ssh/${entry}\`.`,
          });
        }
        if (isOpenSshPrivateKeyUnencrypted(head)) {
          findings.push({
            severity: 'MEDIUM',
            rule: 'sh-ws-unencrypted-ssh-key',
            target: `~/.ssh/${entry}`,
            cwe: 'CWE-522',
            claim: `SSH private key ~/.ssh/${entry} has no passphrase (an infostealer or rogue script can use it immediately)`,
            fix: `Protect with a passphrase (\`ssh-keygen -p -f ~/.ssh/${entry}\`) and store it in macOS Keychain (\`ssh-add --apple-use-keychain\`) or migrate to hardware FIDO2 (\`ed25519-sk\`).`,
          });
        }
      }
    } catch {}
  }
  checked.push(`SSH private keys (${sshKeysChecked} keys checked for permissions and passphrase encryption)`);

  // 3. Exposed non-loopback TCP listeners (`0.0.0.0` / `*:port`)
  if (checkNetwork && (process.platform === 'darwin' || process.platform === 'linux')) {
    const out = safeExec('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN'], 4000);
    const seen = new Set();
    for (const line of out.split('\n').slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 9) continue;
      const proc = cols[0];
      const addr = cols[cols.length - 2] || '';
      if (!/^(\*|0\.0\.0\.0|\[::\]):(\d+)$/.test(addr)) continue;
      if (SYSTEM_LISTEN_ALLOWLIST.has(proc)) continue;
      const port = Number(addr.split(':').pop());
      const key = `${proc}:${port}`;
      if (seen.has(key)) continue;
      seen.add(key);
      exposedListeners.push({ process: proc, address: addr, port });
      findings.push({
        severity: port < 1024 || [3000, 5432, 6379, 8000, 8080, 11434, 27017].includes(port) ? 'HIGH' : 'MEDIUM',
        rule: 'sh-ws-exposed-listener',
        target: `${proc} (${addr})`,
        cwe: 'CWE-668',
        claim: `Process "${proc}" listens on all network interfaces (${addr}) instead of localhost (127.0.0.1)`,
        fix: `Bind ${proc} strictly to 127.0.0.1:${port} unless LAN/Tailscale exposure is intentional.`,
      });
    }
    checked.push(`Local TCP listeners (${exposedListeners.length} non-system wildcard listeners found)`);
  }

  // 4. macOS host hardening posture (FileVault, Firewall, Gatekeeper, SIP)
  if (checkOsPosture && process.platform === 'darwin') {
    const fv = safeExec('fdesetup', ['status']);
    osPosture.filevault = /FileVault is On/i.test(fv) ? 'on' : (fv ? 'off_or_unknown' : 'unknown');
    if (fv && /FileVault is Off/i.test(fv)) {
      findings.push({
        severity: 'CRITICAL',
        rule: 'sh-ws-filevault-off',
        target: 'macOS FileVault',
        cwe: 'CWE-311',
        claim: 'Full-disk encryption (FileVault) is OFF — anyone with physical access to your Mac can read all keys and code',
        fix: 'Enable FileVault immediately in System Settings -> Privacy & Security -> FileVault.',
      });
    }

    const fw = safeExec('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']);
    osPosture.firewall = /enabled/i.test(fw) ? 'on' : (fw ? 'off_or_unknown' : 'unknown');
    if (fw && /disabled/i.test(fw)) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'sh-ws-firewall-off',
        target: 'macOS Application Firewall',
        cwe: 'CWE-284',
        claim: 'macOS Application Firewall is disabled, leaving local services exposed on café/hotel Wi-Fi',
        fix: 'Enable Firewall + Stealth Mode in System Settings -> Network -> Firewall.',
      });
    }

    const gk = safeExec('spctl', ['--status']);
    osPosture.gatekeeper = /assessments enabled/i.test(gk) ? 'on' : (gk ? 'off_or_unknown' : 'unknown');
    if (gk && /assessments disabled/i.test(gk)) {
      findings.push({
        severity: 'HIGH',
        rule: 'sh-ws-gatekeeper-off',
        target: 'macOS Gatekeeper',
        cwe: 'CWE-494',
        claim: 'macOS Gatekeeper assessments are disabled, allowing unsigned malware to execute without warning',
        fix: 'Re-enable Gatekeeper with `sudo spctl --master-enable`.',
      });
    }

    const sip = safeExec('csrutil', ['status']);
    osPosture.sip = /enabled/i.test(sip) ? 'on' : (sip ? 'off_or_unknown' : 'unknown');
    if (sip && /disabled/i.test(sip)) {
      findings.push({
        severity: 'HIGH',
        rule: 'sh-ws-sip-off',
        target: 'macOS System Integrity Protection',
        cwe: 'CWE-269',
        claim: 'System Integrity Protection (SIP) is disabled',
        fix: 'Re-enable SIP from macOS Recovery (`csrutil enable`).',
      });
    }
    checked.push('macOS host posture (FileVault, Application Firewall, Gatekeeper, SIP)');
  }

  // 5. Infostealer dark-web target check: secrets pasted into shell history (NEVER prints or stores secret values)
  const SHELL_SECRET_PATTERNS = [
    { label: 'AWS Access Key', re: /\bAKIA[0-9A-Z]{16}\b/ },
    { label: 'GitHub PAT', re: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/ },
    { label: 'Stripe Live Key', re: /\bsk_live_[A-Za-z0-9]{16,}\b/ },
    { label: 'AI API Key', re: /\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{20,}\b/ },
    { label: 'Slack Token', re: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/ },
    { label: 'Inline Bearer Token', re: /Authorization:\s*Bearer\s+[A-Za-z0-9._-]{24,}/i },
  ];
  let historyLeaks = 0;
  for (const histName of ['.zsh_history', '.bash_history']) {
    const hp = path.join(homeDir, histName);
    if (!fs.existsSync(hp)) continue;
    try {
      const raw = fs.readFileSync(hp, 'utf8');
      const lines = raw.split('\n');
      const matchedLabels = new Set();
      let matchLines = 0;
      for (const line of lines) {
        if (!line || line.length > 4000) continue;
        for (const p of SHELL_SECRET_PATTERNS) {
          if (p.re.test(line)) {
            matchLines++;
            matchedLabels.add(p.label);
            break;
          }
        }
      }
      if (matchLines > 0) {
        historyLeaks += matchLines;
        findings.push({
          severity: 'MEDIUM',
          rule: 'sh-ws-shell-history-secret-leak',
          target: `~/${histName}`,
          cwe: 'CWE-532',
          claim: `~/${histName} contains ${matchLines} line(s) matching live-format secret patterns (${[...matchedLabels].join(', ')}) — prime infostealer target`,
          fix: `Scrub secret lines from ~/${histName}, rotate any exposed tokens, and prefix sensitive shell commands with a leading space (setopt HIST_IGNORE_SPACE) or read from macOS Keychain.`,
        });
      }
    } catch {}
  }
  checked.push(`Shell history infostealer leak check (${historyLeaks} secret-pattern line(s) detected, zero values printed)`);

  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;

  return {
    platform: process.platform,
    elapsed_ms: Date.now() - t0,
    verdict: bySeverity.CRITICAL || bySeverity.HIGH ? 'ACTION_REQUIRED' : (bySeverity.MEDIUM ? 'HARDEN_RECOMMENDED' : 'CLEAN'),
    summary: {
      active_findings: findings.length,
      by_severity: bySeverity,
      credential_files_checked: credFilesChecked,
      ssh_keys_checked: sshKeysChecked,
      exposed_listeners: exposedListeners.length,
    },
    os_posture: osPosture,
    exposed_listeners: exposedListeners,
    findings,
    checked,
    blind_spots: [
      'Never reads or prints secret values, Keychain items, or browser cookies.',
      'Does not inspect macOS TCC privacy database (requires Full Disk Access) or antivirus/EDR kernel sensors.',
    ],
  };
}
