import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditWorkstation, isOpenSshPrivateKeyUnencrypted } from '../src/workstation.mjs';
import { auditAttackSurface } from '../src/attack_surface.mjs';
import { auditDomainDns } from '../src/live.mjs';

test('v0.9.0 workstation audit catches plaintext tokens, loose permissions, and unencrypted SSH keys without printing secrets', () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-ws-test-'));
  try {
    const npmrc = path.join(tmpHome, '.npmrc');
    fs.writeFileSync(npmrc, '//registry.npmjs.org/:_authToken=npm_FAKE_CANARY_TOKEN_987654321\n', { mode: 0o644 });

    const sshDir = path.join(tmpHome, '.ssh');
    fs.mkdirSync(sshDir, { mode: 0o700 });
    // Minimal OpenSSH v1 unencrypted header (`openssh-key-v1\0` + len=4 + `none`)
    const header = Buffer.concat([Buffer.from('openssh-key-v1\0'), Buffer.from([0, 0, 0, 4]), Buffer.from('none')]);
    const unencKey = `-----BEGIN OPENSSH PRIVATE KEY-----\n${header.toString('base64')}\n-----END OPENSSH PRIVATE KEY-----\n`;
    assert.equal(isOpenSshPrivateKeyUnencrypted(unencKey), true);
    fs.writeFileSync(path.join(sshDir, 'id_ed25519'), unencKey, { mode: 0o600 });

    // Encrypted OpenSSH v1 header (`aes256-ctr`)
    const encHdr = Buffer.concat([Buffer.from('openssh-key-v1\0'), Buffer.from([0, 0, 0, 10]), Buffer.from('aes256-ctr')]);
    const encKey = `-----BEGIN OPENSSH PRIVATE KEY-----\n${encHdr.toString('base64')}\n-----END OPENSSH PRIVATE KEY-----\n`;
    assert.equal(isOpenSshPrivateKeyUnencrypted(encKey), false);
    fs.writeFileSync(path.join(sshDir, 'id_encrypted'), encKey, { mode: 0o600 });

    const res = auditWorkstation({ homeDir: tmpHome, checkNetwork: false, checkOsPosture: false });
    const rules = new Set(res.findings.map(f => f.rule));
    assert.equal(rules.has('sh-ws-loose-credential-perms'), true);
    assert.equal(rules.has('sh-ws-plaintext-token-on-disk'), true);
    assert.equal(rules.has('sh-ws-unencrypted-ssh-key'), true);
    assert.equal(res.findings.filter(f => f.target === '~/.ssh/id_encrypted').length, 0);
    // Zero secret leakage guarantee:
    assert.equal(JSON.stringify(res).includes('FAKE_CANARY_TOKEN'), false);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test('v0.9.0 attack-surface mapper ranks Tier-1/2/3 blast radius, SMS/disabled alerts, and direct 2FA links', () => {
  const res = auditAttackSurface({
    observedDomains: ['noreply@github.com', 'billing@stripe.com', 'security@cloudflare.com', 'mail@openai.com', 'jobs@linkedin.com'],
    mfaEvidence: [
      { domain: 'github.com', status: 'passkey', detail: 'Passkey added' },
      { domain: 'cloudflare.com', status: 'totp', detail: 'Authenticator enabled' },
      { domain: 'stripe.com', status: 'sms', detail: 'SMS verification' },
      { domain: 'openai.com', status: 'disabled_alert', detail: '2FA disabled' },
    ],
    runLocalCliChecks: false,
  });

  assert.equal(res.verdict, 'EXPOSED_TIER1_GAPS');
  assert.equal(res.summary.accounts_mapped, 5);
  assert.equal(res.summary.tier1_verified, '2/3');
  const byRule = Object.fromEntries(res.findings.map(f => [`${f.target}:${f.rule}`, f]));
  assert.equal(byRule['OpenAI / ChatGPT:sh-acct-2fa-disabled-alert'].severity, 'CRITICAL');
  assert.equal(byRule['Stripe:sh-acct-weak-sms-2fa'].severity, 'HIGH');
  assert.equal(byRule['Cloudflare:sh-acct-upgrade-to-passkey'].severity, 'LOW');
  assert.equal(byRule['LinkedIn:sh-acct-unverified-2fa'].severity, 'LOW');
  assert.match(byRule['Stripe:sh-acct-weak-sms-2fa'].direct_2fa_url, /^https:\/\/dashboard\.stripe\.com/);
});

test('v0.9.0 passive DNS helper returns structured posture safely on unresolvable host', async () => {
  const res = await auditDomainDns('nonexistent-sh-test-domain.invalid');
  assert.equal(res.apex, 'nonexistent-sh-test-domain.invalid');
  assert.equal(res.spf, null);
  assert.equal(res.dmarc, null);
  assert.ok(res.findings.some(f => f.rule === 'sh-live-missing-spf'));
  assert.ok(res.findings.some(f => f.rule === 'sh-live-missing-dmarc'));
});
