import crypto from 'node:crypto';
import { renderExecutiveReportHtml } from './ui.mjs';
import { computeAttackVectorScore, correlateAttackPaths } from './attack_graph.mjs';

export function buildCoverageReceipt({ repoScan = null, depAudit = null, liveAudit = null, mcpAudit = null, cloudAudit = null, tenantIsolation = null, verifyResult = null }) {
  const checked = [];
  const blindSpots = [];
  let high = 0, medium = 0, low = 0;

  if (repoScan) {
    checked.push(`Source code scan: ${repoScan.summary.files_scanned} files scanned (${repoScan.summary.suppressed_false_positives} false positives filtered, judge=${repoScan.judge_status})`);
    high += repoScan.summary.by_severity.HIGH || 0;
    medium += repoScan.summary.by_severity.MEDIUM || 0;
    low += repoScan.summary.by_severity.LOW || 0;
    blindSpots.push(...(repoScan.coverage_receipt?.blind_spots || []));
  } else {
    blindSpots.push('Source code scan not included in this receipt.');
  }

  if (depAudit) {
    const sc = depAudit.supply_chain_findings || [];
    const scHigh = sc.filter(x => x.severity === 'HIGH').length;
    const scMed = sc.filter(x => x.severity === 'MEDIUM').length;
    checked.push(`Dependencies: ${depAudit.production_packages_checked} packages across [${(depAudit.lockfiles_checked || []).join(', ') || 'none'}] via OSV (${depAudit.vulnerable_packages} advisories), ${depAudit.third_party_scripts_without_sri} scripts missing SRI, ${sc.length} supply-chain/slopsquat flags`);
    high += (depAudit.vulnerable_packages || 0) + scHigh;
    medium += (depAudit.third_party_scripts_without_sri || 0) + scMed;
    blindSpots.push(...(depAudit.blind_spots || []));
  } else {
    blindSpots.push('Third-party dependency CVE and script SRI check not run yet.');
  }

  if (liveAudit) {
    checked.push(`Live passive surface (${liveAudit.target}): HTTP->HTTPS redirect=${liveAudit.http_redirects_to_https}, exposed config files=${liveAudit.exposed_paths.length}, header findings=${liveAudit.findings.length}`);
    for (const f of liveAudit.findings || []) {
      if (f.severity === 'HIGH') high++;
      else if (f.severity === 'MEDIUM') medium++;
      else low++;
    }
  } else {
    blindSpots.push('Live deployed TLS/header/exposed-file check not run yet.');
  }

  if (mcpAudit) {
    checked.push(`MCP & AI-skill config audit: ${mcpAudit.configs_scanned.length} configs, ${mcpAudit.servers_audited} MCP servers, ${mcpAudit.skills_scanned} skills checked (${mcpAudit.summary.active_findings} findings)`);
    high += mcpAudit.summary.by_severity.HIGH || 0;
    medium += mcpAudit.summary.by_severity.MEDIUM || 0;
    low += mcpAudit.summary.by_severity.LOW || 0;
    blindSpots.push(...(mcpAudit.blind_spots || []));
  }

  if (tenantIsolation) {
    checked.push(`Active staging account-isolation & OAuth audit (${tenantIsolation.target}): ${tenantIsolation.isolated_endpoints}/${tenantIsolation.endpoints_tested} endpoints isolated, oauth_checked=${Boolean(tenantIsolation.oauth_check)}, findings=${tenantIsolation.findings.length}`);
    for (const f of tenantIsolation.findings || []) {
      if (f.severity === 'HIGH') high++;
      else if (f.severity === 'MEDIUM') medium++;
      else low++;
    }
    blindSpots.push(...(tenantIsolation.blind_spots || []));
  }

  if (cloudAudit) {
    checked.push(`Live cloud CSPM (${cloudAudit.summary.providers_audited} provider(s), ${cloudAudit.summary.checks_completed} checks): ${cloudAudit.summary.active_findings} findings`);
    for (const f of cloudAudit.findings || []) {
      if (f.severity === 'HIGH' || f.severity === 'CRITICAL') high++;
      else if (f.severity === 'MEDIUM') medium++;
      else low++;
    }
  }

  if (verifyResult) {
    checked.push(`Fix verification: ${verifyResult.status} (remaining findings=${verifyResult.remaining_findings}, test_passed=${verifyResult.test_passed})`);
  }

  blindSpots.push('Human social engineering (phishing, invoice fraud, OAuth consent phishing) is outside automated code scanning — use a callback check and pre-agreed team codeword for payment or credential changes.');

  const generatedAt = new Date().toISOString();
  const verdict = high > 0 ? 'ACTION_REQUIRED_HIGH' : (medium > 0 ? 'HARDENING_RECOMMENDED' : 'CLEAN_FOR_CHECKED_SURFACES');
  const uniqueBlindSpots = [...new Set(blindSpots)];
  const attackVectorScore = computeAttackVectorScore({ repoScan, depAudit, liveAudit, mcpAudit, cloudAudit, tenantIsolation });
  const attackPaths = correlateAttackPaths({ repoScan, depAudit, liveAudit, mcpAudit, cloudAudit, tenantIsolation });

  // Deterministic content digest over checked scope + verdict (zero source code included)
  const attestationSha256 = crypto
    .createHash('sha256')
    .update(JSON.stringify({ generatedAt, verdict, counts: { HIGH: high, MEDIUM: medium, LOW: low }, attack_vector_score: attackVectorScore.exposed_pct, checked, blindSpots: uniqueBlindSpots }))
    .digest('hex')
    .slice(0, 16);

  const markdown = [
    `# Security Hound Coverage Receipt`,
    `- **Generated:** ${generatedAt}`,
    `- **Verdict:** \`${verdict}\` (High: ${high}, Medium: ${medium}, Low: ${low})`,
    `- **Attack Vector Exposure:** \`${attackVectorScore.exposed_pct}%\` exposed · Grade \`${attackVectorScore.grade}\` (target: \`0.0%\`, hardened: \`${attackVectorScore.hardened_pct}%\`)`,
    `- **Attestation Digest:** \`sha256:${attestationSha256}\``,
    '',
    ...(attackPaths.length ? [
      '## Prioritized Attack Paths (Code-to-Live Reachability)',
      ...attackPaths.map(p => `- **[${p.severity} · ${p.reachability}]** ${p.title}: ${p.chain.join(' -> ')}`),
      '',
    ] : []),
    '## Verified Coverage (What Was Actually Checked)',
    ...checked.map(c => `- ${c}`),
    '',
    '## Honest Blind Spots (What Was NOT Checked)',
    ...uniqueBlindSpots.map(b => `- ${b}`),
    '',
    '*Automated coverage summary only — not a formal penetration test or legal compliance certification.*',
  ].join('\n');

  // Compact 8-line shareable GitHub PR / customer trust block
  const prCommentMarkdown = [
    `### Security Hound Receipt — \`${verdict}\``,
    `**Attack Vector Exposure:** \`${attackVectorScore.exposed_pct}%\` (Grade \`${attackVectorScore.grade}\`) | **Findings:** ${high} High · ${medium} Medium · ${low} Low | **Digest:** \`sha256:${attestationSha256}\` | **Local-only:** 0 source lines uploaded`,
    `**Checked:** ${checked.join(' · ')}`,
    `**Honest Blind Spots:** ${uniqueBlindSpots.slice(0, 2).join(' · ')}`,
    `*Automated local check via Security Hound (not a formal penetration test).*`,
  ].join('\n');

  const executiveReportHtml = renderExecutiveReportHtml({
    generatedAt,
    verdict,
    attestationSha256,
    counts: { HIGH: high, MEDIUM: medium, LOW: low },
    checked,
    blindSpots: uniqueBlindSpots,
  });

  return {
    generated_at: generatedAt,
    verdict,
    attestation_sha256: attestationSha256,
    attack_vector_score: attackVectorScore,
    attack_paths: attackPaths,
    counts: { HIGH: high, MEDIUM: medium, LOW: low },
    checked,
    blind_spots: uniqueBlindSpots,
    markdown,
    pr_comment_markdown: prCommentMarkdown,
    executive_report_html: executiveReportHtml,
  };
}
