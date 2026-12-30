import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { handleJsonRpc, TOOLS } from '../src/server.mjs';

test('7-Pillar MCP Eval Standard: aliases, <24KB list, <500ms local latency, Verdict line 1', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sechound-7p-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  fs.writeFileSync(path.join(tmp, 'clean.js'), 'export const add = (a, b) => a + b;\n');

  // Pillar 5: tools/list < 24 KB
  const listBytes = Buffer.byteLength(JSON.stringify({ tools: TOOLS }), 'utf8');
  assert.ok(listBytes < 24_000, `tools/list ${listBytes} >= 24KB`);

  // Pillar 2 + 6 + 7: snake_case alias `repo_path`, <500ms local scan, Verdict on line 1, clear Next action
  const t0 = Date.now();
  const res = await handleJsonRpc({
    jsonrpc: '2.0', id: 10, method: 'tools/call',
    params: { name: 'securityhound_scan_repo', arguments: { repo_path: tmp } },
  });
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 500, `local scan took ${elapsed}ms (>500ms)`);
  assert.equal(res.result.isError, false);
  const text = res.result.content[0].text;
  assert.match(text.split('\n')[0], /^Verdict: CLEAN/);
  assert.match(text, /Next:/);

  // Pillar 2: alias `files` + `test_command` on verify_fix
  const vRes = await handleJsonRpc({
    jsonrpc: '2.0', id: 11, method: 'tools/call',
    params: { name: 'securityhound_verify_fix', arguments: { path: tmp, files: ['clean.js'], test_command: 'node -e "0"' } },
  });
  assert.equal(vRes.result.isError, false);
  assert.match(vRes.result.content[0].text.split('\n')[0], /^Verdict: FIXED/);
});
