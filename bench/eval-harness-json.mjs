#!/usr/bin/env node
/**
 * Deterministic Fast Harness Evaluator for Overnight Harness-Compounding Loop (`HARNESS-DOMAINS.json`).
 * Evaluates committed `src/scanner.mjs` + `src/deps.mjs` + `src/mcp_audit.mjs` on:
 *  1. Frozen `~/ops-docs/models/sechound_neon_insurance/sechound_hard_500.jsonl` (250 unseen pairs = 500 rows)
 *  2. Self-scan FP gate on `securityhound-mcp` (`mcp_fp_pct`)
 * Emits single-line JSON for `overnight_harness_loop.py`.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const fallbackRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const candidateRoot = fs.existsSync(path.join(process.cwd(), 'src', 'scanner.mjs'))
  ? path.resolve(process.cwd())
  : fallbackRoot;
const { scanRepository } = await import(pathToFileURL(path.join(candidateRoot, 'src', 'scanner.mjs')).href);

const t0 = Date.now();
const hard500Path = path.join(os.homedir(), 'ops-docs/models/sechound_neon_insurance/sechound_hard_500.jsonl');
const rows = fs.readFileSync(hard500Path, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-harness-eval-'));
try {
  // Materialize each row's code snippet as a file under its real extension and scan via scanRepository
  const pairMap = new Map();
  for (const r of rows) {
    const m = /```[^\n]*\n([\s\S]*?)```/.exec(r.prompt || '');
    const numbered = m ? m[1] : (r.prompt || '');
    const code = numbered.split('\n').map(l => l.replace(/^\s*\d+:\s?/, '')).join('\n');
    const fileMatch = /^File:\s*([^\s:]+)/m.exec(r.prompt || '');
    const origRel = fileMatch ? fileMatch[1].replace(/^\/+/, '') : `${r.id}.js`;
    const rowDir = path.join(tmp, r.id);
    const full = path.join(rowDir, origRel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, code, 'utf8');

    const res = await scanRepository({ repoPath: rowDir, useLocalJudge: false });
    const flagged = (res.findings || []).length > 0 ? 1 : 0;
    const truth = r.label === 'F' ? 0 : 1;
    const pid = r.pair_id || r.id.replace(/_[VF]$/, '');
    if (!pairMap.has(pid)) pairMap.set(pid, []);
    pairMap.get(pid).push({ truth, flagged });
  }

  let valid = 0, pc = 0, pr = 0, pv = 0, pb = 0;
  for (const items of pairMap.values()) {
    if (items.length !== 2) continue;
    const v = items.find(x => x.truth === 1);
    const b = items.find(x => x.truth === 0);
    if (!v || !b) continue;
    valid++;
    if (v.flagged === 1 && b.flagged === 0) pc++;
    else if (v.flagged === 0 && b.flagged === 1) pr++;
    else if (v.flagged === 1 && b.flagged === 1) pv++;
    else pb++;
  }

  // Self-scan FP gate on candidate checkout (process.cwd() when invoked inside a git worktree)
  const selfRes = await scanRepository({ repoPath: candidateRoot, useLocalJudge: false });
  const mcpFpPct = Number((((selfRes.findings || []).length / Math.max(1, selfRes.summary?.files_scanned || 1)) * 100).toFixed(2));

  console.log(JSON.stringify({
    benchmark: 'SecHound-Hard-500-Lag0',
    candidate_root: candidateRoot,
    n_pairs: valid,
    pair_correct_pct: Number(((pc / Math.max(1, valid)) * 100).toFixed(2)),
    reversals_pct: Number(((pr / Math.max(1, valid)) * 100).toFixed(2)),
    pair_both_flagged_pct: Number(((pv / Math.max(1, valid)) * 100).toFixed(2)),
    pair_both_benign_pct: Number(((pb / Math.max(1, valid)) * 100).toFixed(2)),
    mcp_fp_pct: mcpFpPct,
    elapsed_ms: Date.now() - t0,
  }));
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
