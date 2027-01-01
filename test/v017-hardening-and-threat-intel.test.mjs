import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  isWildcardLoopbackHost,
  isPrivateIpUniversal,
  verifyPublicHostViaDoH,
  validateHiveMindPayload,
  checkPasswordBreachKAnon,
  annotateAdvisoriesWithKevMap,
  auditCertTransparencySubdomains,
} from '../src/threat_intel.mjs';
import { scanRepository } from '../src/scanner.mjs';
import { auditWorkstation } from '../src/workstation.mjs';

test('v0.17 SSRF fortress blocks wildcard loopback DNS, IPv4-mapped IPv6 hex/dot, and DoH private resolutions', async () => {
  assert.equal(isWildcardLoopbackHost('127.0.0.1.nip.io'), true);
  assert.equal(isWildcardLoopbackHost('foo.sslip.io'), true);
  assert.equal(isWildcardLoopbackHost('app.localtest.me'), true);
  assert.equal(isWildcardLoopbackHost('169-254-169-254.evil.com'), true);
  assert.equal(isWildcardLoopbackHost('securityhound.dev'), false);

  assert.equal(isPrivateIpUniversal('127.0.0.1'), true);
  assert.equal(isPrivateIpUniversal('169.254.169.254'), true);
  assert.equal(isPrivateIpUniversal('100.64.0.1'), true);
  assert.equal(isPrivateIpUniversal('::1'), true);
  assert.equal(isPrivateIpUniversal('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateIpUniversal('::ffff:7f00:1'), true);
  assert.equal(isPrivateIpUniversal('::ffff:a9fe:a9fe'), true);
  assert.equal(isPrivateIpUniversal('fe80::1'), true);
  assert.equal(isPrivateIpUniversal('1.1.1.1'), false);
  assert.equal(isPrivateIpUniversal('2606:4700:4700::1111'), false);

  // Simulated DNS rebinding / custom domain pointing to AWS IMDS 169.254.169.254 via DoH
  const mockDoH = async () => ({
    ok: true,
    json: async () => ({ Answer: [{ type: 1, data: '169.254.169.254' }] }),
  });
  await assert.rejects(
    () => verifyPublicHostViaDoH('rebind.attacker.example', mockDoH),
    /SSRF protection/i,
  );
});

test('v0.17 /hivemind validator rejects poisoned fields, XSS, private IOCs, and unknown tools', () => {
  const poisoned = validateHiveMindPayload({
    schema: 'sechound.hivemind.v1',
    tool: 'securityhound_scan_repo',
    rule_counts: { '<script>alert(1)</script>': 1 },
  });
  assert.equal(poisoned.ok, false);

  const extraField = validateHiveMindPayload({
    schema: 'sechound.hivemind.v1',
    tool: 'securityhound_scan_repo',
    secret_leak: 'ghp_123456789012345678901234567890123456',
  });
  assert.equal(extraField.ok, false);

  const privatePkg = validateHiveMindPayload({
    schema: 'sechound.hivemind.v1',
    tool: 'securityhound_check_package',
    public_package_iocs: ['npm:@private-corp/secret'],
  });
  assert.equal(privatePkg.ok, false);

  const valid = validateHiveMindPayload({
    schema: 'sechound.hivemind.v1',
    event: 'scan_summary',
    tool: 'securityhound_scan_repo',
    findings_total: 1,
    high_count: 1,
    grade: 'B',
    rule_counts: { 'sh-ts-sqli-interpolation': 1 },
    cwe_counts: { 'CWE-89': 1 },
    public_package_iocs: [],
  });
  assert.equal(valid.ok, true);
});

test('v0.17 HIBP k-Anonymity sends ONLY 5-char SHA-1 prefix with Add-Padding and matches locally', async () => {
  let seenUrl = '';
  let seenPadding = '';
  // SHA-1("password123") = CBFDAC6008F9CAB4083784CBD1874F76618D2A97 (prefix CBFDA, suffix C6008F9CAB4083784CBD1874F76618D2A97)
  const mockFetch = async (url, opts) => {
    seenUrl = url;
    seenPadding = opts?.headers?.['Add-Padding'] || '';
    return {
      ok: true,
      text: async () => '0018A45C4D1DEF81644B54AB7F969B88D65:1\r\nC6008F9CAB4083784CBD1874F76618D2A97:126927\r\n',
    };
  };
  const hit = await checkPasswordBreachKAnon('password123', mockFetch);
  assert.equal(seenUrl, 'https://api.pwnedpasswords.com/range/CBFDA');
  assert.equal(seenPadding, 'true');
  assert.equal(hit.breached, true);
  assert.equal(hit.breach_count, 126927);
  assert.equal(hit.privacy, 'only-5-char-sha1-prefix-transmitted');

  const miss = await checkPasswordBreachKAnon('ultra-unique-passphrase-never-seen-2027!', mockFetch);
  assert.equal(miss.breached, false);
  assert.equal(miss.breach_count, 0);
});

test('v0.17 CISA KEV upgrades actively exploited CVEs to CRITICAL with ransomware flag', () => {
  const kevMap = new Map([
    ['CVE-2024-99999', {
      cve: 'CVE-2024-99999',
      known_ransomware_use: 'Known',
      date_added: '2026-12-01',
      required_action: 'Upgrade immediately',
    }],
  ]);
  const res = annotateAdvisoriesWithKevMap([
    { id: 'GHSA-1234', aliases: ['CVE-2024-99999'], severity: 'HIGH', package: 'demo' },
    { id: 'GHSA-5678', aliases: ['CVE-2024-11111'], severity: 'MEDIUM', package: 'other' },
  ], kevMap);
  assert.equal(res.kev_matches, 1);
  assert.equal(res.advisories[0].severity, 'CRITICAL');
  assert.equal(res.advisories[0].actively_exploited_kev, true);
  assert.equal(res.advisories[0].known_ransomware_use, 'Known');
  assert.equal(res.advisories[1].severity, 'MEDIUM');
});

test('v0.17 Certificate Transparency flags exposed staging/admin subdomains and stays clean on normal hosts', async () => {
  const mockCt = async () => ({
    ok: true,
    json: async () => [
      { name_value: 'example.com\nwww.example.com\nstaging.example.com\nadmin-db.example.com\napi.example.com' },
    ],
  });
  const res = await auditCertTransparencySubdomains('example.com', mockCt);
  assert.equal(res.status, 'checked');
  assert.equal(res.risky_subdomains.includes('staging.example.com'), true);
  assert.equal(res.risky_subdomains.includes('admin-db.example.com'), true);
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].rule, 'sh-live-ct-exposed-shadow-subdomains');
});

test('v0.17 scanner ignores PEM header mentions in docstrings while catching real private keys', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v017-pem-'));
  try {
    fs.writeFileSync(path.join(tmp, 'doc.py'), 'HELP = "(starting with \'-----BEGIN RSA PRIVATE KEY-----\' or \'-----BEGIN PRIVATE KEY-----\')"\n');
    const clean = await scanRepository({ repoPath: tmp, useLocalJudge: false });
    assert.equal(clean.findings.filter(f => f.rule === 'sh-hardcoded-live-secret').length, 0);

    const fakeKey = '-----BEGIN ' + 'PRIVATE KEY-----\n' + 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7testkeybody123456\n' + '-----END PRIVATE KEY-----\n';
    fs.writeFileSync(path.join(tmp, 'real.js'), `const k = \`${fakeKey}\`;\n`);
    const dirty = await scanRepository({ repoPath: tmp, useLocalJudge: false });
    assert.equal(dirty.findings.filter(f => f.rule === 'sh-hardcoded-live-secret').length, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v0.17 workstation detects shell history secret leaks without printing secret values', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v017-ws-'));
  try {
    const fakeTok = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4';
    fs.writeFileSync(path.join(tmp, '.zsh_history'), `ls -la\ncurl -H "Authorization: token ${fakeTok}" https://api.github.com\n`);
    const res = auditWorkstation({ homeDir: tmp, checkNetwork: false, checkOsPosture: false });
    const leak = res.findings.find(f => f.rule === 'sh-ws-shell-history-secret-leak');
    assert.ok(leak, 'Expected shell history leak finding');
    assert.equal(JSON.stringify(res).includes(fakeTok), false, 'Must NEVER print or store secret value');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v0.17.1 precision: ignores bluemonday-sanitized Go template.HTML and stub test-server PEM fixtures', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v0171-prec-'));
  try {
    fs.writeFileSync(path.join(tmp, 'safe.go'), `package r\nimport "html/template"\nfunc f(buf []byte) template.HTML { return template.HTML(sanitizer.SanitizeBytes(buf)) }\n`);
    const fakeKey = '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----\n' + 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n' + '-----END OPENSSH PRIVATE KEY-----\n';
    fs.writeFileSync(path.join(tmp, 'stub_ssh_server.go'), `package ssh\nconst k = \`${fakeKey}\`\n`);
    const res = await scanRepository({ repoPath: tmp, useLocalJudge: false });
    assert.equal(res.findings.filter(f => f.rule === 'sh-go-template-xss').length, 0);
    assert.equal(res.findings.filter(f => f.rule === 'sh-hardcoded-live-secret').length, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v0.17.2 precision: ignores TS PascalCase enum SQL templates, multi-placeholder builders, comment evals, and redis.eval()', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v0172-prec-'));
  try {
    fs.writeFileSync(path.join(tmp, 'safe.ts'), `
      const q1 = db.prepare(\`SELECT id FROM items WHERE status IN (\${FetchStatus.Initial}, \${FetchStatus.Pending})\`);
      const q2 = db.prepare(\`INSERT INTO kv VALUES \${batch.map(() => '(?, ?)').join(', ')}\`);
      // 15 min per eval(s)
      const r = await redisClient.eval(luaScript, 1, key);
      const badSql = db.prepare(\`SELECT * FROM users WHERE email = '\${req.body.email}'\`);
      const badEval = eval(userInput);
    `);
    const res = await scanRepository({ repoPath: tmp, useLocalJudge: false });
    const sqli = res.findings.filter(f => f.rule === 'sh-ts-sqli-interpolation');
    const ev = res.findings.filter(f => f.rule === 'sh-dynamic-eval');
    assert.equal(sqli.length, 1, 'should catch only real req.body.email SQLi, ignoring enum + placeholder builders');
    assert.equal(ev.length, 1, 'should catch only real eval(userInput), ignoring comment + redisClient.eval()');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
