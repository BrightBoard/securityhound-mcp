/**
 * v0.15.0 — Enterprise AI Agent & Model Supply-Chain Auditor
 *
 * Covers the two CISO-grade 2026-2027 AI security capabilities no legacy AppSec/CNAPP tool covers:
 *   1. CaMeL Privilege-Boundary Audit (DeepMind/ETH "Defeating Prompt Injections by Design"):
 *      - Untrusted LLM/RAG/email/web/tool output flowing directly into privileged shell/write/payment sinks
 *        without a capability gate, schema allowlist, or human approval check.
 *   2. Z-PEFT / LoRA & Model-Artifact Supply-Chain Audit (displaces Protect AI Guardian):
 *      - Unsafe pickle / torch.load() without weights_only=True (RCE-on-load)
 *      - HuggingFace from_pretrained(..., trust_remote_code=True) without pinned 40-char commit SHA revision
 *      - LoRA adapter_config.json Z-PEFT anomalies (extreme lora_alpha/r > 8 sleeper amplification,
 *        unpinned remote base model, lm_head/embed_tokens modules_to_save backdoor surface)
 *      - Invisible Unicode tag characters (U+E0001..U+E007F) & Bidi overrides hidden in prompts/code/skills
 */

function lineOf(txt, pos) {
  let n = 1;
  for (let i = 0; i < pos && i < txt.length; i++) {
    if (txt.charCodeAt(i) === 10) n++;
  }
  return n;
}

const UNTRUSTED_AI_VAR_RE = /\b(?:llm|model|agent|assistant|tool|mcp|rag|email|mail|pdf|doc|web|scraped|untrusted|retrieved)[A-Za-z0-9_]*(?:Output|Response|Result|Text|Body|Content|Args|Cmd|Command|Sql|Url|Payload)\b/;
const CAPABILITY_GUARD_RE = /\b(?:approve|approval|confirm|allowlist|whitelist|capability|sandbox|validate|sanitize|schema\.parse|zod|policy|humanInTheLoop|requireApproval|isAllowed)\b/i;

export function scanAiSupplyChainFile(rel, ext, txt) {
  const findings = [];
  const base = rel.split('/').pop() || rel;
  const add = (rule, severity, cwe, pos, claim, suggested_fix) => {
    findings.push({
      rule,
      severity,
      cwe,
      file: rel,
      line: lineOf(txt, pos),
      claim,
      suggested_fix,
    });
  };

  // 1. Invisible Unicode Tag / Bidi Stealth (works across all text/code/prompt/skill files)
  const uniMatch = /[\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC01-\uDC7F]/.exec(txt);
  if (uniMatch) {
    add(
      'sh-ai-unicode-tag-stealth',
      'HIGH',
      'CWE-116',
      uniMatch.index,
      'Hidden Unicode tag or bidirectional override characters detected (stealth prompt-injection / Trojan Source vector)',
      'Strip all U+E0001..U+E007F tag characters and U+202A..U+202E / U+2066..U+2069 bidi controls before passing text to an agent or compiler.'
    );
  }

  // 2. Python ML / Model Artifact Supply-Chain (Pickle RCE & unpinned trust_remote_code)
  if (ext === '.py') {
    for (const m of txt.matchAll(/\btorch\.load\s*\(([^)]*)\)/gs)) {
      if (!/\bweights_only\s*=\s*True\b/.test(m[1])) {
        add(
          'sh-ai-pickle-unsafe-load',
          'HIGH',
          'CWE-502',
          m.index,
          'torch.load() called without weights_only=True (arbitrary pickle RCE on untrusted model weights)',
          'Use safetensors (`safetensors.torch.load_file`) or pass `weights_only=True` to `torch.load()`.'
        );
      }
    }
    for (const m of txt.matchAll(/\b(?:pickle|cPickle|dill|cloudpickle)\.loads?\s*\(/g)) {
      add(
        'sh-ai-pickle-unsafe-load',
        'HIGH',
        'CWE-502',
        m.index,
        'Unsafe pickle deserialization can execute arbitrary code when loading model or cache artifacts',
        'Replace pickle with safetensors, JSON, or Parquet for untrusted model/data artifacts.'
      );
    }
    for (const m of txt.matchAll(/from_pretrained\s*\((?:[^)(]|\([^)]*\))*trust_remote_code\s*=\s*True(?:[^)(]|\([^)]*\))*\)/gs)) {
      if (!/\brevision\s*=\s*['"][0-9a-f]{40}['"]/i.test(m[0])) {
        add(
          'sh-ai-remote-code-unpinned',
          'HIGH',
          'CWE-494',
          m.index,
          'from_pretrained(..., trust_remote_code=True) without a pinned 40-char commit SHA revision (remote code rug-pull risk)',
          'Remove `trust_remote_code=True` or pin an audited immutable 40-character `revision="<sha>"`.'
        );
      }
    }
  }

  // 3. LoRA / PEFT adapter_config.json Z-PEFT & Provenance Audit
  if (base === 'adapter_config.json') {
    try {
      const cfg = JSON.parse(txt);
      const r = Number(cfg.r || 0);
      const alpha = Number(cfg.lora_alpha || 0);
      if (r > 0 && alpha / r > 8) {
        add(
          'sh-ai-lora-zpeft-amplification',
          'HIGH',
          'CWE-494',
          0,
          `LoRA adapter has extreme lora_alpha/r scaling ratio (${alpha}/${r} = ${(alpha / r).toFixed(1)}x > 8x, Z-PEFT sleeper-trigger anomaly)`,
          'Inspect adapter provenance and weight norms; standard LoRA uses lora_alpha/r between 1x and 4x.'
        );
      }
      const saved = Array.isArray(cfg.modules_to_save) ? cfg.modules_to_save.map(String) : [];
      if (saved.some(s => /lm_head|embed_tokens/i.test(s))) {
        add(
          'sh-ai-lora-embedding-backdoor-surface',
          'MEDIUM',
          'CWE-494',
          0,
          `LoRA adapter modifies high-risk output/embedding heads (${saved.join(', ')}) — verify provenance and SHA-256 pin`,
          'Verify adapter provenance, pin SHA-256 digest in your model manifest, and run backdoor/sleeper canary evals before promotion.'
        );
      }
      if (!cfg.base_model_name_or_path || typeof cfg.base_model_name_or_path !== 'string') {
        add(
          'sh-ai-lora-missing-provenance',
          'MEDIUM',
          'CWE-345',
          0,
          'LoRA adapter_config.json is missing base_model_name_or_path provenance',
          'Record the exact pinned base_model_name_or_path and SHA-256 digest in your adapter manifest.'
        );
      }
    } catch {
      // Malformed JSON handled elsewhere
    }
  }

  // 4. CaMeL Privilege-Boundary Audit (JS/TS & Python agent code)
  if (ext === '.js' || ext === '.mjs' || ext === '.ts' || ext === '.tsx' || ext === '.py') {
    const privSinkRe = ext === '.py'
      ? /\b(?:os\.system|subprocess\.(?:run|Popen|call)|shutil\.rmtree|send_email|stripe\.(?:Transfer|Payout)\.create)\s*\(([^\n]{1,220})\)/g
      : /\b(?:execSync|exec|spawn|spawnSync|rmSync|writeFileSync|sendEmail|sendMail|stripe\.transfers\.create|stripe\.payouts\.create)\s*\(([^\n]{1,220})\)/g;

    for (const m of txt.matchAll(privSinkRe)) {
      const argStr = m[1] || '';
      if (!UNTRUSTED_AI_VAR_RE.test(argStr)) continue;
      // Check surrounding 400 chars for an explicit CaMeL capability/approval boundary
      const winStart = Math.max(0, m.index - 400);
      const win = txt.slice(winStart, m.index + m[0].length + 120);
      if (!CAPABILITY_GUARD_RE.test(win)) {
        add(
          'sh-camel-untrusted-to-privileged-sink',
          'HIGH',
          'CWE-74',
          m.index,
          'CaMeL privilege boundary violated: untrusted AI/tool/document output flows directly into a privileged shell, file, email, or payment sink without an approval or allowlist gate',
          'Separate control flow from untrusted data (CaMeL pattern): validate arguments against a strict capability allowlist or require explicit human approval before executing privileged tools.'
        );
      }
    }
  }

  return findings;
}
