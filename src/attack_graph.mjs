/**
 * v0.13.0 — Attack Vector Exposure Score + Code-to-Live Attack-Path Graph
 *
 * Bridges Wiz's #1 moat ("is this code/IaC/package bug actually reachable from the internet?")
 * into standalone local-first Security Hound (zero code uploaded, <5 ms correlation).
 *
 * Produces:
 *   1. attack_vector_score: transparent 0%..100% exposure score (goal = 0.0%) across audited vectors
 *   2. attack_paths: prioritized multi-layer exploit chains linking Code -> Deps -> IaC/Cloud -> Live Edge -> AI/MCP
 */

const VECTOR_WEIGHTS = {
  code_taint: 22,
  dependencies_supply_chain: 18,
  iac_containers: 14,
  cloud_cspm: 14,
  live_edge_tls: 12,
  ai_mcp_agents: 12,
  identity_workstation: 8,
};

function severityPenalty(sev) {
  const s = String(sev || '').toUpperCase();
  if (s === 'CRITICAL') return 45;
  if (s === 'HIGH') return 28;
  if (s === 'MEDIUM') return 10;
  return 3;
}

function classifyRuleVector(rule = '', source = '') {
  const r = String(rule).toLowerCase();
  if (source === 'cloud' || r.startsWith('sh-cloud-')) return 'cloud_cspm';
  if (source === 'live' || r.startsWith('sh-live-')) return 'live_edge_tls';
  if (source === 'mcp' || r.startsWith('sh-mcp-') || r.startsWith('sh-agent-') || r.startsWith('sh-camel-') || r.startsWith('sh-ai-')) return 'ai_mcp_agents';
  if (source === 'deps' || r.startsWith('sh-npm-') || r.startsWith('sh-py-pth') || r.startsWith('sh-pkg-') || r.includes('sri') || r.includes('osv')) return 'dependencies_supply_chain';
  if (r.startsWith('sh-tf-') || r.startsWith('sh-k8s-') || r.startsWith('sh-docker-') || r.startsWith('sh-rls-') || r.startsWith('sh-supabase-')) return 'iac_containers';
  if (source === 'workstation' || source === 'attack_surface' || r.startsWith('sh-ws-') || r.startsWith('sh-2fa-')) return 'identity_workstation';
  return 'code_taint';
}

export function computeAttackVectorScore({
  repoScan = null,
  depAudit = null,
  liveAudit = null,
  mcpAudit = null,
  cloudAudit = null,
  tenantIsolation = null,
  workstationAudit = null,
  attackSurface = null,
} = {}) {
  const buckets = {};
  const initBucket = key => {
    if (!buckets[key]) buckets[key] = { checked: true, high: 0, medium: 0, low: 0, raw_penalty: 0 };
  };

  const addFinding = (f, src) => {
    const v = classifyRuleVector(f?.rule || f?.advisory_id || '', src);
    initBucket(v);
    const sev = String(f?.severity || (src === 'deps' && f?.advisory_id ? 'HIGH' : 'MEDIUM')).toUpperCase();
    if (sev === 'CRITICAL' || sev === 'HIGH') buckets[v].high++;
    else if (sev === 'MEDIUM') buckets[v].medium++;
    else buckets[v].low++;
    buckets[v].raw_penalty += severityPenalty(sev);
  };

  if (repoScan) {
    initBucket('code_taint');
    initBucket('iac_containers');
    for (const f of repoScan.findings || []) addFinding(f, 'repo');
  }
  if (depAudit) {
    initBucket('dependencies_supply_chain');
    for (const a of depAudit.advisories || []) addFinding({ severity: 'HIGH', rule: 'osv-advisory', ...a }, 'deps');
    for (const f of depAudit.supply_chain_findings || []) addFinding(f, 'deps');
    for (const s of depAudit.sri_findings || []) addFinding({ severity: 'MEDIUM', rule: 'missing-sri', ...s }, 'deps');
  }
  if (liveAudit) {
    initBucket('live_edge_tls');
    for (const f of liveAudit.findings || []) addFinding(f, 'live');
  }
  if (mcpAudit) {
    initBucket('ai_mcp_agents');
    for (const f of mcpAudit.findings || []) addFinding(f, 'mcp');
  }
  if (cloudAudit) {
    initBucket('cloud_cspm');
    for (const f of cloudAudit.findings || []) addFinding(f, 'cloud');
  }
  if (tenantIsolation) {
    initBucket('code_taint');
    for (const f of tenantIsolation.findings || []) addFinding(f, 'repo');
  }
  if (workstationAudit) {
    initBucket('identity_workstation');
    for (const f of workstationAudit.findings || []) addFinding(f, 'workstation');
  }
  if (attackSurface) {
    initBucket('identity_workstation');
    for (const f of attackSurface.findings || []) addFinding(f, 'attack_surface');
  }

  let totalWeight = 0;
  let weightedExposure = 0;
  let totalHigh = 0;
  let totalFindings = 0;
  const vectorBreakdown = {};

  for (const [k, b] of Object.entries(buckets)) {
    const w = VECTOR_WEIGHTS[k] || 10;
    // Saturating smooth exposure per vector: 0 findings -> 0%, 1 HIGH -> 28%, 3+ HIGH -> up to 100%
    const vecExposedPct = Math.min(100, b.raw_penalty);
    totalWeight += w;
    weightedExposure += (vecExposedPct / 100) * w;
    totalHigh += b.high;
    totalFindings += b.high + b.medium + b.low;
    vectorBreakdown[k] = {
      exposed_pct: Number(vecExposedPct.toFixed(1)),
      high: b.high,
      medium: b.medium,
      low: b.low,
    };
  }

  const exposedPct = totalWeight > 0 ? Number(((weightedExposure / totalWeight) * 100).toFixed(1)) : 0.0;
  const hardenedPct = Number((100 - exposedPct).toFixed(1));
  const grade =
    exposedPct === 0 ? 'A+' :
    exposedPct <= 5 ? 'A' :
    exposedPct <= 15 ? 'B' :
    exposedPct <= 35 ? 'C' :
    exposedPct <= 60 ? 'D' : 'F';

  return {
    exposed_pct: exposedPct,
    hardened_pct: hardenedPct,
    grade,
    target_pct: 0.0,
    vectors_audited: Object.keys(buckets).length,
    high_critical_findings: totalHigh,
    total_findings: totalFindings,
    vector_breakdown: vectorBreakdown,
  };
}

export function correlateAttackPaths({
  repoScan = null,
  depAudit = null,
  liveAudit = null,
  mcpAudit = null,
  cloudAudit = null,
  tenantIsolation = null,
} = {}) {
  const paths = [];
  const repoFindings = repoScan?.findings || [];
  const liveFindings = liveAudit?.findings || [];
  const cloudFindings = cloudAudit?.findings || [];
  const mcpFindings = mcpAudit?.findings || [];
  const depFindings = [...(depAudit?.advisories || []), ...(depAudit?.supply_chain_findings || [])];

  const hasWebVuln = repoFindings.filter(f => /sqli|idor|findunique|auth|jwt|ssrf|xss|redirect|webhook|deser|xxe|cmd/i.test(f.rule || ''));
  const hasSecret = repoFindings.filter(f => /secret|key|token/i.test(f.rule || ''));
  const hasIaC = repoFindings.filter(f => /^sh-(?:tf|k8s|docker|rls|supabase)/i.test(f.rule || ''));
  const hasExposedEdge = liveFindings.length > 0 || cloudFindings.some(f => /tls|https|hsts|s3|sg|rls|branch/i.test(f.rule || ''));

  // Chain 1: Internet-Exposed Code-to-Cloud Exploit Path (Wiz-style reachability!)
  if (hasWebVuln.length > 0 && (liveAudit || hasExposedEdge)) {
    paths.push({
      id: 'path-internet-code-to-data',
      severity: 'CRITICAL',
      reachability: 'INTERNET_EXPOSED',
      title: 'Internet-facing endpoint reaches exploitable application vulnerability',
      chain: [
        liveAudit ? `Live edge (${liveAudit.target}, HTTP ${liveAudit.status})` : 'Public cloud edge / IaC surface',
        ...hasWebVuln.slice(0, 3).map(f => `${f.file}:${f.line} (${f.rule})`),
        ...(hasIaC.slice(0, 1).map(f => `Cloud/Data layer: ${f.file}:${f.line} (${f.rule})`)),
      ],
      blast_radius: 'Unauthenticated or cross-tenant data theft directly from the public internet.',
      fix_order: [
        `Patch ${hasWebVuln[0].file}:${hasWebVuln[0].line} (${hasWebVuln[0].rule}) first.`,
        liveFindings.length ? `Harden live edge headers/TLS on ${liveAudit.target}.` : 'Lock public cloud storage / RLS policies.',
      ],
    });
  }

  // Chain 2: Supply-Chain / CI-to-Cloud Pivot (2026 Twelve Days / ChainDrop class)
  const hasCiOrPkg = depFindings.length > 0 || repoFindings.some(f => /^sh-gha-|^sh-npm-|^sh-py-pth/i.test(f.rule || ''));
  if (hasCiOrPkg) {
    const first = depFindings[0] || repoFindings.find(f => /^sh-gha-|^sh-npm-|^sh-py-pth/i.test(f.rule || ''));
    paths.push({
      id: 'path-supply-chain-pivot',
      severity: 'HIGH',
      reachability: 'SUPPLY_CHAIN_ENTRY',
      title: 'Build pipeline or dependency hook can harvest cloud/CI tokens',
      chain: [
        first.file ? `${first.file}:${first.line || 1} (${first.rule || first.advisory_id})` : `Dependency ${first.package || 'unknown'} (${first.advisory_id || first.rule})`,
        hasSecret.length ? `Hardcoded secret in ${hasSecret[0].file}:${hasSecret[0].line}` : 'CI runner / developer environment secrets',
        cloudFindings.length ? `Cloud target: ${cloudFindings[0].target} (${cloudFindings[0].rule})` : 'Production deployment & package publish pipeline',
      ],
      blast_radius: '2026 ChainDrop/LiteLLM-class token theft pivoting from dev/CI into production cloud.',
      fix_order: [
        'Pin GitHub Actions to full 40-char commit SHAs and remove unsafe lifecycle/.pth hooks.',
        'Upgrade vulnerable packages and enforce branch protection on main.',
      ],
    });
  }

  // Chain 3: AI Agent / MCP Control-Plane Hijack (2026 Okta/Windsurf MCP class)
  if (mcpFindings.length > 0) {
    paths.push({
      id: 'path-mcp-agent-hijack',
      severity: mcpFindings.some(f => f.severity === 'HIGH') ? 'CRITICAL' : 'MEDIUM',
      reachability: 'AGENT_CONTROL_PLANE',
      title: 'AI agent / MCP configuration exposes local keys or unpinned tool execution',
      chain: [
        ...mcpFindings.slice(0, 3).map(f => `${f.file}:${f.line || 1} (${f.rule})`),
        'Connected coding agent with shell/file access',
      ],
      blast_radius: 'Indirect prompt injection or MCP rug pull can exfiltrate ~/.ssh, .env, and cloud tokens.',
      fix_order: [
        'Quarantine poisoned skills, pin MCP versions with `securityhound pin`, and install `securityhound guard install`.',
      ],
    });
  }

  // Chain 4: Cloud / IaC Misconfiguration Exposure (2026 IDScan / FortiBleed class)
  if (hasIaC.length > 0 || cloudFindings.length > 0) {
    paths.push({
      id: 'path-cloud-misconfig-exposure',
      severity: [...hasIaC, ...cloudFindings].some(f => f.severity === 'HIGH') ? 'HIGH' : 'MEDIUM',
      reachability: 'INTERNET_EXPOSED',
      title: 'Cloud infrastructure or live edge misconfiguration widens attack surface',
      chain: [
        ...hasIaC.slice(0, 2).map(f => `${f.file}:${f.line} (${f.rule})`),
        ...cloudFindings.slice(0, 2).map(f => `${f.target} (${f.rule})`),
      ],
      blast_radius: 'Direct external exposure of storage buckets, admin ports, legacy TLS, or unprotected main branches.',
      fix_order: [
        'Block public bucket/SG access, enforce TLS 1.2 + Always HTTPS + HSTS, and enable GitHub branch protection.',
      ],
    });
  }

  // Chain 5: Active Multi-Tenant Isolation Failure
  if (tenantIsolation && (tenantIsolation.findings || []).length > 0) {
    paths.push({
      id: 'path-tenant-isolation-breach',
      severity: 'CRITICAL',
      reachability: 'INTERNET_EXPOSED',
      title: 'Verified cross-tenant data access or OAuth redirect weakness on staging',
      chain: [
        `Target: ${tenantIsolation.target}`,
        ...tenantIsolation.findings.slice(0, 2).map(f => `${f.endpoint} (${f.rule})`),
      ],
      blast_radius: 'Customer A can directly read or hijack Customer B account data.',
      fix_order: ['Scope every data query by authenticated tenant/org ID and re-run `securityhound_test_tenant_isolation`.'],
    });
  }

  return paths;
}
