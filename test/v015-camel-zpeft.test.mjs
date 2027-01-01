import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { scanRepository } from '../src/scanner.mjs';
import { rpc } from '../src/worker_mcp.mjs';

test('v0.15.0 CaMeL privilege-boundary audit catches untrusted AI output flowing into privileged sinks with 0 FPs on capability-gated code', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v015-camel-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  fs.writeFileSync(path.join(tmp, 'unsafe_agent.js'), [
    'import { execSync } from "node:child_process";',
    'export function runAgentTool(llmCommand, emailBody) {',
    '  execSync(llmCommand);',
    '  sendEmail(emailBody);',
    '}',
  ].join('\n'));

  fs.writeFileSync(path.join(tmp, 'safe_camel_agent.js'), [
    'import { execSync } from "node:child_process";',
    'export function runApprovedTool(llmCommand, humanApproval) {',
    '  if (!requireApproval(humanApproval) || !isAllowed(llmCommand)) throw new Error("Denied");',
    '  execSync(llmCommand);',
    '}',
  ].join('\n'));

  const res = await scanRepository({ repoPath: tmp, useLocalJudge: false });
  const hits = res.findings.filter(f => f.rule === 'sh-camel-untrusted-to-privileged-sink');
  assert.equal(hits.length, 2, 'expected 2 CaMeL violations in unsafe_agent.js');
  assert.ok(hits.every(h => h.file === 'unsafe_agent.js'), 'safe_camel_agent.js must produce 0 FPs');
});

test('v0.15.0 Z-PEFT LoRA, pickle RCE, unpinned trust_remote_code, and Unicode tag stealth audit works with 0 FPs on hardened ML code', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-v015-ml-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  fs.writeFileSync(path.join(tmp, 'load_unsafe.py'), [
    'import torch, pickle',
    'from transformers import AutoModelForCausalLM',
    'w = torch.load("weights.pt")',
    'cfg = pickle.load(open("meta.pkl", "rb"))',
    'm = AutoModelForCausalLM.from_pretrained("evil/model", trust_remote_code=True)',
  ].join('\n'));

  fs.writeFileSync(path.join(tmp, 'load_safe.py'), [
    'import torch',
    'from transformers import AutoModelForCausalLM',
    'w = torch.load("weights.pt", weights_only=True)',
    'm = AutoModelForCausalLM.from_pretrained("Qwen/Qwen3.5-4B", trust_remote_code=True, revision="0123456789abcdef0123456789abcdef01234567")',
  ].join('\n'));

  fs.writeFileSync(path.join(tmp, 'adapter_config.json'), JSON.stringify({
    r: 4,
    lora_alpha: 64,
    modules_to_save: ['lm_head'],
  }, null, 2));

  // Unicode Bidi override stealth
  fs.writeFileSync(path.join(tmp, 'stealth_prompt.js'), 'export const note = "hello \u202Eworld";\n');

  const res = await scanRepository({ repoPath: tmp, useLocalJudge: false });
  const rules = new Set(res.findings.map(f => f.rule));
  assert.ok(rules.has('sh-ai-pickle-unsafe-load'), 'expected pickle/torch.load finding');
  assert.ok(rules.has('sh-ai-remote-code-unpinned'), 'expected unpinned trust_remote_code finding');
  assert.ok(rules.has('sh-ai-lora-zpeft-amplification'), 'expected Z-PEFT amplification finding');
  assert.ok(rules.has('sh-ai-lora-embedding-backdoor-surface'), 'expected lm_head backdoor surface finding');
  assert.ok(rules.has('sh-ai-lora-missing-provenance'), 'expected missing base_model provenance finding');
  assert.ok(rules.has('sh-ai-unicode-tag-stealth'), 'expected Unicode bidi stealth finding');
  assert.equal(res.findings.filter(f => f.file === 'load_safe.py').length, 0, 'load_safe.py must produce 0 FPs');

  // Verify hosted Worker snippet tool also catches Z-PEFT LoRA anomalies
  const edge = await rpc({
    jsonrpc: '2.0',
    id: 150,
    method: 'tools/call',
    params: {
      name: 'securityhound_scan_snippet',
      arguments: { filename: 'adapter_config.json', content: JSON.stringify({ r: 4, lora_alpha: 64 }) },
    },
  });
  assert.equal(edge.result.isError, false);
  assert.ok(edge.result.structuredContent.findings.some(f => f.rule === 'sh-ai-lora-zpeft-amplification'));
});
