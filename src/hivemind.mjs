/**
 * Security Hound v0.16.0 — Privacy-Preserving Cross-User Hive-Mind Telemetry
 *
 * Hard Privacy Invariants (enforced in code, verified by unit tests):
 *   1. ZERO source code, file paths, repo names, URLs, secrets, emails, or customer PII ever included.
 *   2. ONLY strict allowlisted metadata: `sh-*` rule IDs, `CWE-*` IDs, language keys, integer counts,
 *      exposure grade (A+..F), verified-fix outcome, and strictly public unscoped npm/PyPI typosquat names.
 *   3. Local stdio/CLI NEVER phones home by default (`SECHOUND_HIVEMIND=1` opt-in required).
 *   4. Hosted MCP (`mcp.securityhound.dev`) emits anonymous rule/CWE/grade aggregates only into Analytics Engine.
 */

const SAFE_RULE_RE = /^sh-[a-z0-9-]{2,56}$/;
const SAFE_CWE_RE = /^CWE-\d{1,5}$/;
const SAFE_LANG_RE = /^\.?[a-z0-9_-]{1,16}$/i;
const SAFE_GRADE_SET = new Set(['A+', 'A', 'B', 'C', 'D', 'F']);
const SAFE_PUBLIC_PKG_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/; // strictly unscoped public package names only (never @org/private!)

/**
 * Strip all private context and return a strictly allowlisted anonymous Hive-Mind signal (~120 bytes).
 */
export function buildAnonymousHiveSignal({ tool = 'unknown', result = {}, event = 'scan_summary' } = {}) {
  const safeEvent = ['scan_summary', 'fix_verified', 'ioc_public_threat'].includes(event) ? event : 'scan_summary';
  const safeTool = /^securityhound_[a-z0-9_]{2,40}$/.test(String(tool)) ? String(tool) : 'unknown';

  const findings = Array.isArray(result?.findings) ? result.findings : [];
  const ruleCounts = {};
  const cweCounts = {};

  for (const f of findings) {
    const r = String(f?.rule || '').trim();
    if (SAFE_RULE_RE.test(r)) ruleCounts[r] = (ruleCounts[r] || 0) + 1;
    const c = String(f?.cwe || '').trim().toUpperCase();
    if (SAFE_CWE_RE.test(c)) cweCounts[c] = (cweCounts[c] || 0) + 1;
  }

  const languages = [];
  const rawLangs = result?.coverage_receipt?.languages;
  if (rawLangs && typeof rawLangs === 'object' && !Array.isArray(rawLangs)) {
    for (const k of Object.keys(rawLangs).slice(0, 12)) {
      if (SAFE_LANG_RE.test(k)) languages.push(k.toLowerCase());
    }
  }

  const rawGrade = String(result?.attack_vector_score?.grade || '');
  const grade = SAFE_GRADE_SET.has(rawGrade) ? rawGrade : null;

  // Herd-immunity IOC: strictly public unscoped malicious/typosquat package names ONLY (never private @org/pkg!)
  const publicPackageIocs = [];
  if (safeTool === 'securityhound_check_package' && result?.verdict && result.verdict !== 'SAFE') {
    const pkg = String(result?.package || '').trim().toLowerCase();
    const eco = result?.ecosystem === 'pypi' ? 'pypi' : 'npm';
    if (SAFE_PUBLIC_PKG_RE.test(pkg) && !pkg.startsWith('@') && !pkg.includes('/')) {
      publicPackageIocs.push(`${eco}:${pkg}`);
    }
  }

  return {
    schema: 'sechound.hivemind.v1',
    event: safeEvent,
    tool: safeTool,
    findings_total: findings.length,
    high_count: Number(result?.summary?.by_severity?.HIGH ?? findings.filter(f => f?.severity === 'HIGH' || f?.severity === 'CRITICAL').length) || 0,
    grade,
    fix_verified: safeEvent === 'fix_verified' ? Boolean(result?.remaining_findings === 0) : null,
    rule_counts: ruleCounts,
    cwe_counts: cweCounts,
    languages,
    public_package_iocs: publicPackageIocs,
  };
}

/**
 * Compact pipe-delimited analytics tag (<= 160 chars, strictly allowlisted tokens) for Cloudflare Analytics Engine.
 */
export function formatHiveAnalyticsTag(signal) {
  if (!signal || typeof signal !== 'object') return 'none';
  const topRules = Object.entries(signal.rule_counts || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([r, n]) => `${r}:${n}`)
    .join(',');
  const ioc = (signal.public_package_iocs || []).slice(0, 2).join(',');
  const parts = [
    `g=${signal.grade || 'NA'}`,
    `n=${Number(signal.findings_total) || 0}`,
    topRules ? `r=${topRules}` : '',
    ioc ? `ioc=${ioc}` : '',
  ].filter(Boolean);
  return parts.join('|').slice(0, 160);
}

/**
 * Opt-in local Hive-Mind emitter. Disabled by default (0 bytes leave machine unless SECHOUND_HIVEMIND=1).
 * Never throws and never blocks local tool responses.
 */
export async function maybeEmitLocalHiveSignal({ tool, result, event = 'scan_summary', fetchImpl = globalThis.fetch } = {}) {
  if (process.env.SECHOUND_HIVEMIND !== '1') return { emitted: false, reason: 'opt_in_disabled' };
  const endpoint = process.env.SECHOUND_HIVEMIND_URL || 'https://mcp.securityhound.dev/hivemind';
  const signal = buildAnonymousHiveSignal({ tool, result, event });
  try {
    await fetchImpl(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(signal),
      signal: AbortSignal.timeout(1500),
    });
    return { emitted: true, signal };
  } catch {
    return { emitted: false, reason: 'network_ignored' };
  }
}
