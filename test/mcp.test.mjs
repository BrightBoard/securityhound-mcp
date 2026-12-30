import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import test from 'node:test';
import { SERVER_INSTRUCTIONS, TOOLS } from '../src/server.mjs';

const BIN = path.resolve(import.meta.dirname, '../bin/securityhound-mcp.mjs');

function startClient() {
  const child = spawn(process.execPath, [BIN], { stdio: ['pipe', 'pipe', 'pipe'] });
  const pending = new Map();
  let buf = '';
  child.stdout.on('data', chunk => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    }
  });
  let nextId = 1;
  return {
    call(method, params = {}) {
      const id = nextId++;
      return new Promise(resolve => {
        pending.set(id, resolve);
        child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
      });
    },
    close() {
      child.kill();
    },
  };
}

test('MCP metadata meets mcp-tool-words, Anthropic honesty, and Glama grade-A limits', () => {
  assert.ok(SERVER_INSTRUCTIONS.length <= 512, `instructions too long: ${SERVER_INSTRUCTIONS.length}`);
  assert.match(SERVER_INSTRUCTIONS, /not a formal penetration test/i);
  const listBytes = Buffer.byteLength(JSON.stringify({ tools: TOOLS }), 'utf8');
  assert.ok(listBytes <= 25_000, `tools/list too large: ${listBytes}`);
  for (const t of TOOLS) {
    assert.match(t.name, /^securityhound_[a-z_]+$/);
    const words = t.description.trim().split(/\s+/).length;
    assert.ok(words <= 48, `${t.name} description too verbose (${words} words)`);
    for (const flag of ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint']) {
      assert.equal(typeof t.annotations[flag], 'boolean', `${t.name} missing boolean ${flag}`);
    }
  }
  // Honesty assertions from MCP Suite Hub review
  const verifyTool = TOOLS.find(t => t.name === 'securityhound_verify_fix');
  const receiptTool = TOOLS.find(t => t.name === 'securityhound_receipt');
  assert.equal(verifyTool.annotations.readOnlyHint, false);
  assert.equal(receiptTool.annotations.openWorldHint, true);
});

test('JSON-RPC handles notifications silently, clamps protocolVersion, and returns -32602 on invalid params', async () => {
  const { handleJsonRpc } = await import('../src/server.mjs');
  assert.equal(await handleJsonRpc({ jsonrpc: '2.0', method: 'notifications/cancelled' }), null);
  const init = await handleJsonRpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2099-01-01' } });
  assert.equal(init.result.protocolVersion, '2025-03-26');
  const bad = await handleJsonRpc({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'securityhound_scan_repo', arguments: {} } });
  assert.equal(bad.error.code, -32602);
});

test('stdio MCP server scans, verifies fix, audits deps/SRI, blocks SSRF, and builds receipt', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sechound-test-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // 1. Seed a mini vulnerable repo (SQLi + missing SRI script + package-lock)
  fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(tmp, 'src/api.js'),
    'export function find(db, req) {\n  const id = req.query.id;\n  return db.prepare(`SELECT * FROM users WHERE id = ${id}`).all();\n}\n'
  );
  fs.writeFileSync(
    path.join(tmp, 'index.html'),
    '<html><head><script src="https://cdn.example.com/shop.js"></script></head><body>Hi</body></html>\n'
  );
  fs.writeFileSync(
    path.join(tmp, 'package-lock.json'),
    JSON.stringify({ name: 'demo', lockfileVersion: 3, packages: { '': { name: 'demo' } } })
  );

  const client = startClient();
  t.after(() => client.close());

  const init = await client.call('initialize', { protocolVersion: '2025-03-26' });
  assert.equal(init.result.serverInfo.name, 'securityhound-mcp');

  const list = await client.call('tools/list');
  assert.equal(list.result.tools.length, 5);

  // Scan vulnerable repo
  const scanRes = await client.call('tools/call', {
    name: 'securityhound_scan_repo',
    arguments: { repoPath: tmp, useLocalJudge: false },
  });
  assert.equal(scanRes.result.isError, false);
  const scanData = scanRes.result.structuredContent;
  assert.equal(scanData.summary.by_severity.HIGH, 1);
  assert.equal(scanData.findings[0].rule, 'sh-ts-sqli-interpolation');

  // Audit deps & SRI (offline checkOsv=false for deterministic unit test)
  const depsRes = await client.call('tools/call', {
    name: 'securityhound_audit_deps',
    arguments: { repoPath: tmp, checkOsv: false },
  });
  assert.equal(depsRes.result.structuredContent.third_party_scripts_without_sri, 1);

  // SSRF protection on audit_live blocks localhost/private IPs
  const ssrfRes = await client.call('tools/call', {
    name: 'securityhound_audit_live',
    arguments: { url: 'http://127.0.0.1:8080/admin' },
  });
  assert.equal(ssrfRes.result.isError, true);
  assert.match(ssrfRes.result.content[0].text, /SSRF|private|non-public/i);

  // Patch SQLi and verify fix
  fs.writeFileSync(
    path.join(tmp, 'src/api.js'),
    'export function find(db, req) {\n  const id = req.query.id;\n  return db.prepare("SELECT * FROM users WHERE id = ?").bind(id).all();\n}\n'
  );
  const verifyRes = await client.call('tools/call', {
    name: 'securityhound_verify_fix',
    arguments: { repoPath: tmp, changedFiles: ['src/api.js'], testCommand: 'node -e "process.exit(0)"' },
  });
  assert.equal(verifyRes.result.structuredContent.status, 'FIXED');
  assert.equal(verifyRes.result.structuredContent.test_passed, true);

  // Build coverage receipt
  const receiptRes = await client.call('tools/call', {
    name: 'securityhound_receipt',
    arguments: { repoPath: tmp, checkOsv: false },
  });
  assert.match(receiptRes.result.structuredContent.markdown, /Security Hound Coverage Receipt/);
  assert.match(receiptRes.result.structuredContent.markdown, /Honest Blind Spots/);
});
