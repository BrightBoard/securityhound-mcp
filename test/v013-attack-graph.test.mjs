import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { computeAttackVectorScore, correlateAttackPaths } from '../src/attack_graph.mjs';
import { buildCoverageReceipt } from '../src/receipt.mjs';
import { handleJsonRpc } from '../src/server.mjs';

test('v0.13.0 Attack Vector Exposure Score hits 0.0% (A+) on clean surfaces and scales accurately with severity', () => {
  const clean = computeAttackVectorScore({
    repoScan: { findings: [] },
    depAudit: { advisories: [], supply_chain_findings: [], sri_findings: [] },
    cloudAudit: { findings: [] },
    liveAudit: { findings: [] },
    mcpAudit: { findings: [] },
  });
  assert.equal(clean.exposed_pct, 0.0);
  assert.equal(clean.hardened_pct, 100.0);
  assert.equal(clean.grade, 'A+');
  assert.equal(clean.high_critical_findings, 0);

  const dirty = computeAttackVectorScore({
    repoScan: { findings: [{ severity: 'HIGH', rule: 'sh-ts-sqli-interpolation' }, { severity: 'HIGH', rule: 'sh-tf-public-s3' }] },
    cloudAudit: { findings: [{ severity: 'HIGH', rule: 'sh-cloud-cf-no-always-https' }] },
    mcpAudit: { findings: [{ severity: 'HIGH', rule: 'sh-mcp-tool-poisoning' }] },
  });
  assert.ok(dirty.exposed_pct > 20, `expected >20% exposure, got ${dirty.exposed_pct}`);
  assert.equal(dirty.high_critical_findings, 4);
  assert.notEqual(dirty.grade, 'A+');
});

test('v0.13.0 Code-to-Live Attack-Path Graph correlates Wiz-style internet-exposed, supply-chain, and MCP chains', () => {
  const paths = correlateAttackPaths({
    repoScan: {
      findings: [
        { severity: 'HIGH', rule: 'sh-crossfile-sqli', file: 'src/api.js', line: 12 },
        { severity: 'HIGH', rule: 'sh-tf-public-s3', file: 'infra.tf', line: 4 },
        { severity: 'HIGH', rule: 'sh-gha-secret-exfil', file: '.github/workflows/ci.yml', line: 15 },
      ],
    },
    liveAudit: {
      target: 'https://demo.example.com',
      status: 200,
      findings: [{ severity: 'MEDIUM', rule: 'sh-live-missing-csp' }],
    },
    mcpAudit: {
      findings: [{ severity: 'HIGH', rule: 'sh-mcp-tool-poisoning', file: 'SKILL.md', line: 2 }],
    },
  });
  const ids = new Set(paths.map(p => p.id));
  assert.ok(ids.has('path-internet-code-to-data'), 'expected internet-exposed code-to-data chain');
  assert.ok(ids.has('path-supply-chain-pivot'), 'expected supply-chain pivot chain');
  assert.ok(ids.has('path-mcp-agent-hijack'), 'expected MCP agent hijack chain');
  assert.equal(paths.find(p => p.id === 'path-internet-code-to-data').reachability, 'INTERNET_EXPOSED');

  const receipt = buildCoverageReceipt({
    repoScan: { summary: { files_scanned: 10, suppressed_false_positives: 0, by_severity: { HIGH: 2, MEDIUM: 0, LOW: 0 } }, judge_status: 'disabled', findings: [{ severity: 'HIGH', rule: 'sh-crossfile-sqli', file: 'src/api.js', line: 12 }], coverage_receipt: { blind_spots: [] } },
    liveAudit: { target: 'https://demo.example.com', status: 200, http_redirects_to_https: true, exposed_paths: [], findings: [{ severity: 'MEDIUM', rule: 'sh-live-missing-csp' }] },
  });
  assert.ok(receipt.attack_vector_score.exposed_pct > 0);
  assert.ok(receipt.attack_paths.length >= 1);
  assert.match(receipt.markdown, /Attack Vector Exposure:/);
  assert.match(receipt.markdown, /Prioritized Attack Paths/);
});

test('v0.13.0 MCP cloud/scan tools emit attack_vector_score and canonical Domain Hound cross-pitch contract', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v013-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  fs.writeFileSync(path.join(tmp, 'clean.js'), 'export const ok = true;\n');

  const cloudRes = await handleJsonRpc({
    jsonrpc: '2.0',
    id: 130,
    method: 'tools/call',
    params: { name: 'securityhound_audit_cloud', arguments: { providers: ['supabase'], repoPath: tmp } },
  });
  assert.equal(cloudRes.result.isError, false);
  const sc = cloudRes.result.structuredContent;
  assert.equal(sc.attack_vector_score.exposed_pct, 0);
  assert.equal(sc.attack_vector_score.grade, 'A+');
  const dh = sc.relatedHounds.find(h => h.hound === 'domainhound');
  assert.equal(dh.site, 'https://domainhound.dev');
  assert.equal(dh.mcp, 'https://mcp.domainhound.dev/mcp');
  assert.equal(dh.buyDirect, 'https://buy.domainhound.dev/start');
  assert.equal(dh.proBundle, 'https://auth.houndpack.dev/buy/houndpack-pro');
  assert.match(cloudRes.result.content[0].text, /Domain Hound/);
});
