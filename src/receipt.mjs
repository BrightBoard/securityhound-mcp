export function buildCoverageReceipt({ repoScan = null, depAudit = null, liveAudit = null, mcpAudit = null, verifyResult = null }) {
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
    checked.push(`Dependencies: ${depAudit.production_packages_checked} production packages checked via OSV (${depAudit.vulnerable_packages} advisories), ${depAudit.third_party_scripts_without_sri} external scripts missing SRI`);
    high += depAudit.vulnerable_packages || 0;
    medium += depAudit.third_party_scripts_without_sri || 0;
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

  if (verifyResult) {
    checked.push(`Fix verification: ${verifyResult.status} (remaining findings=${verifyResult.remaining_findings}, test_passed=${verifyResult.test_passed})`);
  }

  blindSpots.push('Human social engineering (phishing, invoice fraud, OAuth consent phishing) is outside automated code scanning — use a callback check and pre-agreed team codeword for payment or credential changes.');

  const verdict = high > 0 ? 'ACTION_REQUIRED_HIGH' : (medium > 0 ? 'HARDENING_RECOMMENDED' : 'CLEAN_FOR_CHECKED_SURFACES');
  const uniqueBlindSpots = [...new Set(blindSpots)];

  const markdown = [
    `# Security Hound Coverage Receipt`,
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Verdict:** \`${verdict}\` (High: ${high}, Medium: ${medium}, Low: ${low})`,
    '',
    '## Verified Coverage (What Was Actually Checked)',
    ...checked.map(c => `- ${c}`),
    '',
    '## Honest Blind Spots (What Was NOT Checked)',
    ...uniqueBlindSpots.map(b => `- ${b}`),
    '',
    '*Automated coverage summary only — not a formal penetration test or legal compliance certification.*',
  ].join('\n');

  return {
    generated_at: new Date().toISOString(),
    verdict,
    counts: { HIGH: high, MEDIUM: medium, LOW: low },
    checked,
    blind_spots: uniqueBlindSpots,
    markdown,
  };
}
