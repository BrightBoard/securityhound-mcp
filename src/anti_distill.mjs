/**
 * Anti-Distillation & Model Extraction Defense Layer for Closed Security Hound APIs.
 *
 * Proprietary BrightBoard AS IP Policy:
 *  - Trained Judge / Inspector weights are never shipped or open-sourced.
 *  - External APIs NEVER expose raw logits, full probability vectors, internal margins,
 *    calibration temperatures, or chain-of-thought traces (eliminates logit distillation).
 *  - Systematic pair-probing (e.g. minimal-diff CVE scraping to extract decision boundaries)
 *    and high-rate anonymous/key bursts are detected and throttled automatically.
 */

const FORBIDDEN_INTERNAL_FIELDS = [
  'logits',
  'logprobs',
  'top_logprobs',
  'probs',
  'probabilities',
  'prob',
  'margin',
  'temperature_T',
  'raw_scores',
  'reasoning_trace',
  'chain_of_thought',
  'model_weights',
  'adapter_id',
];

/**
 * Strip all soft-label / distillation-enabling internals from an external Judge/Inspector verdict.
 * Returns only a coarse calibrated decision tier ('BLOCK' | 'WARN' | 'PASS' | 'REVIEW')
 * plus safe, rule-grounded remediation metadata.
 */
export function sanitizeExternalVerdict(raw) {
  if (!raw || typeof raw !== 'object') {
    return { decision: 'REVIEW', safe_to_ship: false };
  }

  const v = String(raw.verdict || raw.top_label || '').toUpperCase();
  let decision = 'REVIEW';
  if (v === 'V' || v === 'BLOCK') decision = 'BLOCK';
  else if (v === 'H' || v === 'WARN') decision = 'WARN';
  else if (v === 'F' || v === 'PASS') decision = 'PASS';

  const out = {
    decision,
    safe_to_ship: decision === 'PASS',
  };

  if (raw.rule) out.rule = String(raw.rule);
  if (raw.severity) out.severity = String(raw.severity);
  if (raw.cwe) out.cwe = String(raw.cwe);
  if (raw.fix) out.fix = String(raw.fix);
  if (raw.agent_fix_spec && typeof raw.agent_fix_spec === 'object') {
    out.agent_fix_spec = { ...raw.agent_fix_spec };
  }

  // Defense-in-depth assert: ensure no forbidden key ever slips through
  for (const key of FORBIDDEN_INTERNAL_FIELDS) {
    delete out[key];
  }
  return out;
}

/**
 * Token-shingle Jaccard similarity on normalized code snippets to spot
 * systematic minimal-diff boundary probing (a classic model-extraction pattern).
 */
function tokenShingles(code) {
  const toks = String(code || '')
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const set = new Set();
  for (let i = 0; i < Math.max(1, toks.length - 2); i++) {
    set.add(toks.slice(i, i + 3).join(' '));
  }
  return set;
}

function jaccard(a, b) {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

export class ExtractionGuard {
  constructor({ maxPerHour = 400, maxNearDupPairsPerHour = 25, nearDupMin = 0.60, nearDupMax = 0.995 } = {}) {
    this.maxPerHour = maxPerHour;
    this.maxNearDupPairsPerHour = maxNearDupPairsPerHour;
    this.nearDupMin = nearDupMin;
    this.nearDupMax = nearDupMax;
    this.state = new Map();
  }

  check(apiKey, snippet, nowMs = Date.now()) {
    const key = String(apiKey || 'anonymous');
    const cutoff = nowMs - 3_600_000;
    let bucket = this.state.get(key);
    if (!bucket) {
      bucket = { timestamps: [], recentShingles: [], nearDupHits: [] };
      this.state.set(key, bucket);
    }

    bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);
    bucket.nearDupHits = bucket.nearDupHits.filter((t) => t > cutoff);

    if (bucket.timestamps.length >= this.maxPerHour) {
      return { allowed: false, reason: 'rate_limit_exceeded', retryAfterSec: 300 };
    }

    const sh = tokenShingles(snippet);
    let isNearDup = false;
    for (const prev of bucket.recentShingles) {
      const sim = jaccard(sh, prev);
      if (sim >= this.nearDupMin && sim <= this.nearDupMax) {
        isNearDup = true;
        break;
      }
    }
    if (isNearDup) {
      bucket.nearDupHits.push(nowMs);
    }
    bucket.recentShingles.push(sh);
    if (bucket.recentShingles.length > 64) bucket.recentShingles.shift();

    if (bucket.nearDupHits.length >= this.maxNearDupPairsPerHour) {
      return { allowed: false, reason: 'extraction_probe_detected', retryAfterSec: 900 };
    }

    bucket.timestamps.push(nowMs);
    return { allowed: true, reason: 'ok', nearDupCount1h: bucket.nearDupHits.length };
  }
}
