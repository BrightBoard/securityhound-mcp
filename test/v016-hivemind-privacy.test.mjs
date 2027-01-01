import test from 'node:test';
import assert from 'node:assert/strict';
import { buildAnonymousHiveSignal, formatHiveAnalyticsTag, maybeEmitLocalHiveSignal } from '../src/hivemind.mjs';

test('v0.16.0 Hive-Mind sanitizer strips all source code, paths, secrets, and private scoped packages', () => {
  const signal = buildAnonymousHiveSignal({
    tool: 'securityhound_scan_repo',
    result: {
      repo: '/Users/acme-secret/super-private-bank-app',
      attack_vector_score: { grade: 'B', exposed_pct: 12 },
      coverage_receipt: { languages: { '.ts': 10, '.py': 4, '/etc/passwd': 1 } },
      findings: [
        {
          file: 'src/payments/secret-stripe-key.ts',
          line: 42,
          severity: 'HIGH',
          rule: 'sh-hardcoded-live-secret',
          cwe: 'CWE-798',
          claim: 'Found sk_live_SUPERSECRET1234567890 for ceo@privatebank.com',
          evidence: 'const k = "sk_live_SUPERSECRET1234567890"',
        },
        {
          file: 'evil/custom-path.js',
          rule: 'not-allowlisted-rule-with-secret',
          cwe: 'INVALID',
        },
      ],
    },
  });

  const serialized = JSON.stringify(signal);
  assert.doesNotMatch(serialized, /acme-secret|private-bank|secret-stripe-key|sk_live_|privatebank\.com|\/etc\/passwd/);
  assert.equal(signal.rule_counts['sh-hardcoded-live-secret'], 1);
  assert.equal(signal.rule_counts['not-allowlisted-rule-with-secret'], undefined);
  assert.equal(signal.cwe_counts['CWE-798'], 1);
  assert.deepEqual(signal.languages, ['.ts', '.py']);
  assert.equal(signal.grade, 'B');

  const tag = formatHiveAnalyticsTag(signal);
  assert.equal(tag, 'g=B|n=2|r=sh-hardcoded-live-secret:1');
});

test('v0.16.0 Hive-Mind IOC allows public unscoped typosquat packages and blocks private @org packages', () => {
  const pub = buildAnonymousHiveSignal({
    tool: 'securityhound_check_package',
    event: 'ioc_public_threat',
    result: { ecosystem: 'npm', package: 'lodahs', verdict: 'BLOCK_TYPOSQUAT', findings: [{ rule: 'sh-pkg-typosquat-suspect', cwe: 'CWE-829', severity: 'HIGH' }] },
  });
  assert.deepEqual(pub.public_package_iocs, ['npm:lodahs']);

  const priv = buildAnonymousHiveSignal({
    tool: 'securityhound_check_package',
    event: 'ioc_public_threat',
    result: { ecosystem: 'npm', package: '@acme-internal/secret-sdk', verdict: 'BLOCK_SLOPSQUAT', findings: [{ rule: 'sh-pkg-slopsquat-not-found', cwe: 'CWE-829', severity: 'HIGH' }] },
  });
  assert.deepEqual(priv.public_package_iocs, []);
});

test('v0.16.0 Local Hive-Mind emitter is strictly opt-in (0 bytes sent by default)', async () => {
  let called = 0;
  const fakeFetch = async () => { called++; return { ok: true }; };
  delete process.env.SECHOUND_HIVEMIND;
  const r1 = await maybeEmitLocalHiveSignal({ tool: 'securityhound_scan_repo', result: {}, fetchImpl: fakeFetch });
  assert.equal(r1.emitted, false);
  assert.equal(called, 0);

  process.env.SECHOUND_HIVEMIND = '1';
  try {
    const r2 = await maybeEmitLocalHiveSignal({ tool: 'securityhound_scan_repo', result: { findings: [] }, fetchImpl: fakeFetch });
    assert.equal(r2.emitted, true);
    assert.equal(called, 1);
  } finally {
    delete process.env.SECHOUND_HIVEMIND;
  }
});
