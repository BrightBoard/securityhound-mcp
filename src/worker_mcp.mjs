/**
 * Security Hound Hosted Edge MCP Server (https://mcp.securityhound.dev/mcp)
 *
 * Lightweight Streamable HTTP MCP facade for Claude web/mobile, ChatGPT, Gemini, Grok, and Codex.
 * Keeps full private multi-file repository scans strictly local via stdio (`npx -y github:BrightBoard/securityhound-mcp`)
 * while providing zero-install edge verification for:
 *   1. securityhound_audit_live           — Passive HTTPS/TLS/HSTS/CSP/CORS/exposed-file & 3rd-party SRI audit
 *   2. securityhound_check_package        — Pre-install npm/PyPI typosquat, 72h quarantine & lifecycle firewall
 *   3. securityhound_scan_snippet         — Instant <5 ms audit of pasted code, IaC/K8s/Docker, GHA, or MCP/SKILL.md
 *   4. securityhound_audit_attack_surface — Blast-radius ranked Tier-1/2/3 account 2FA & Passkey exposure mapper
 *   5. securityhound_receipt              — Combined live + snippet Coverage Receipt with Attack Vector Score & Attack Graph
 */

import { recordUsage } from './usage.mjs';
import { buildAnonymousHiveSignal, formatHiveAnalyticsTag } from './hivemind.mjs';
import { checkPackageBeforeInstall } from './check_pkg.mjs';
import { scanIacFile } from './iac_audit.mjs';
import { scanDeepLanguageFile } from './taint_engine.mjs';
import { scanAiSupplyChainFile } from './ai_supply_chain.mjs';
import { computeAttackVectorScore, correlateAttackPaths } from './attack_graph.mjs';
import {
  isWildcardLoopbackHost,
  isPrivateIpUniversal,
  verifyPublicHostViaDoH,
  validateHiveMindPayload,
  auditCertTransparencySubdomains,
} from './threat_intel.mjs';

const VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26'];
const MAX_BYTES = 512 * 1024;
const ALLOWED_ORIGINS = new Set([
  'https://claude.ai',
  'https://claude.com',
  'https://chatgpt.com',
  'https://chat.openai.com',
  'https://gemini.google.com',
  'https://aistudio.google.com',
  'https://grok.com',
  'https://x.ai',
]);

export const SERVER_INFO = {
  name: 'securityhound-mcp',
  title: 'Security Hound',
  version: '0.17.0',
  websiteUrl: 'https://securityhound.dev',
  icons: [
    {
      src: 'https://securityhound.dev/assets/securityhound-icon-512.png',
      mimeType: 'image/png',
      sizes: ['512x512'],
    },
  ],
};

export const SERVER_INSTRUCTIONS =
  'Use securityhound_audit_live for public HTTPS URLs, securityhound_check_package before npm/PyPI install, securityhound_scan_snippet for pasted code/IaC/MCP snippets, securityhound_audit_attack_surface for 2FA blast radius, and securityhound_receipt for a full coverage receipt. ' +
  'For full private repo scans with zero code upload, run `npx -y github:BrightBoard/securityhound-mcp` locally. ' +
  'Not a formal penetration test or legal compliance certification. Never sends exploit traffic.';

const UPGRADE_OPTION = {
  dossier: {
    sku: 'security-dossier',
    price: '$49 one-time',
    moment: 'Close an enterprise security questionnaire or investor review today',
    label: 'Signed Security Dossier PDF + SHA-256 evidence pack (100% credited to Pro/Team for 14 days)',
    url: 'https://auth.houndpack.dev/buy/security-dossier',
  },
  pro: {
    sku: 'security-pro',
    price: '$29/mo',
    moment: 'Keep every future PR, package, and live domain locked down 24/7',
    label: 'Continuous Watch Pro (solo): 24/7 PR gate, daily domain/TLS & package drift alerts',
    url: 'https://auth.houndpack.dev/buy/security-pro',
  },
  team: {
    sku: 'security-team',
    price: '$149/mo flat (up to 10 devs)',
    moment: 'Protect the whole team without per-seat pricing (60-80% less than Aikido, Snyk, or Semgrep)',
    label: 'Continuous Watch Team: up to 10 devs flat, multi-repo PR gates, cloud watch & unlimited signed dossiers',
    url: 'https://auth.houndpack.dev/buy/security-team',
  },
  pricingUrl: 'https://securityhound.dev/pricing.html',
};

const RELATED_HOUNDS = [
  {
    hound: 'domainhound',
    name: 'Domain Hound',
    site: 'https://domainhound.dev',
    url: 'https://domainhound.dev',
    mcp: 'https://mcp.domainhound.dev/mcp',
    buyDirect: 'https://buy.domainhound.dev/start',
    proBundle: 'https://auth.houndpack.dev/buy/houndpack-pro',
    when: 'Fix missing SPF/DMARC/CAA, lock defensive lookalike domains, or cut renewal bills 20% in one chat',
  },
  { hound: 'contracthound', name: 'Contract Hound', url: 'https://contracthound.dev', when: 'Audit SOC2, DPA, or enterprise MSA security clauses' },
  { hound: 'saleshound', name: 'Sales Hound', url: 'https://saleshound.dev', when: 'Verify SPF, DKIM, and DMARC domain spoofing protection' },
];

function buildContextualUpgradeCue(toolName, findingsCount) {
  if (toolName === 'securityhound_receipt') {
    return 'Need buyer or investor proof today? Export a [Signed Security Dossier ($49 one-time)](https://auth.houndpack.dev/buy/security-dossier), or lock in 24/7 watch with [Pro ($29/mo)](https://auth.houndpack.dev/buy/security-pro) / [Team Flat for 10 devs ($149/mo)](https://auth.houndpack.dev/buy/security-team).';
  }
  if (toolName === 'securityhound_audit_live') {
    return 'Keep live headers, TLS, and third-party scripts locked after today: turn on daily drift watch with [Pro ($29/mo)](https://auth.houndpack.dev/buy/security-pro) or [Team Flat ($149/mo, up to 10 devs)](https://auth.houndpack.dev/buy/security-team).';
  }
  if (findingsCount === 0) {
    return 'Clean today. Keep future PRs and package updates from reopening a hole with [Continuous Watch Pro ($29/mo)](https://auth.houndpack.dev/buy/security-pro) or [Team Flat ($149/mo, up to 10 devs)](https://auth.houndpack.dev/buy/security-team).';
  }
  return 'Fix these free right now. When you want 24/7 PR & package protection, upgrade to [Pro ($29/mo)](https://auth.houndpack.dev/buy/security-pro) or [Team Flat ($149/mo, up to 10 devs)](https://auth.houndpack.dev/buy/security-team) ([Pricing](https://securityhound.dev/pricing.html)).';
}
const DOMAIN_PITCH =
  '\nDomain DNS / lookalike tip: Fix missing SPF/DMARC/CAA or lock defensive domains with [Domain Hound](https://domainhound.dev).';

export const TOOLS = [
  {
    name: 'securityhound_audit_live',
    title: 'Check live site security',
    description:
      'Passively checks a public HTTPS website or API for missing HTTPS redirects, security headers, unsafe CORS, exposed config paths, and third-party scripts missing SRI. To inspect pasted source or IaC, use securityhound_scan_snippet.',
    annotations: { title: 'Check live site security', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['url'],
      properties: {
        url: { type: 'string', minLength: 8, maxLength: 512, description: 'Public HTTPS site URL (example: "https://example.com").' },
        checkExposedPaths: { type: 'boolean', description: 'Check /.git/HEAD and /.env passively (example: true).' },
        checkSubdomains: { type: 'boolean', description: 'Check Certificate Transparency logs for exposed staging/admin subdomains (example: false).' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['target', 'status', 'verdict', 'attack_vector_score', 'findings'],
      properties: {
        target: { type: 'string' },
        status: { type: 'number' },
        verdict: { type: 'string' },
        attack_vector_score: { type: 'object' },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'securityhound_check_package',
    title: 'Check package before install',
    description:
      'Checks an npm or PyPI package before install for typosquatting, slopsquatting, <7-day quarantine risk, and malicious install scripts. To check a live site, use securityhound_audit_live.',
    annotations: { title: 'Check package before install', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['packageName'],
      properties: {
        ecosystem: { type: 'string', enum: ['npm', 'pypi'], description: '"npm" or "pypi" (example: "npm").' },
        packageName: { type: 'string', minLength: 1, maxLength: 128, description: 'Package name (example: "lodash").' },
        offline: { type: 'boolean', description: 'Run offline typosquat checks only (example: false).' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['ecosystem', 'package', 'verdict', 'attack_vector_score', 'findings'],
      properties: {
        ecosystem: { type: 'string' },
        package: { type: 'string' },
        verdict: { type: 'string' },
        attack_vector_score: { type: 'object' },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'securityhound_scan_snippet',
    title: 'Audit code or snippet',
    description:
      'Audits a pasted code, Terraform, Kubernetes, Dockerfile, GitHub Actions, SQL RLS, or SKILL.md snippet in milliseconds without storing code. To check packages before install, use securityhound_check_package.',
    annotations: { title: 'Audit code or snippet', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['content'],
      properties: {
        filename: { type: 'string', minLength: 1, maxLength: 128, description: 'Filename hint (example: "route.js", "infra.tf", "SKILL.md").' },
        content: { type: 'string', minLength: 1, maxLength: 65536, description: 'Snippet text to inspect read-only (example: "FROM node:18-alpine").' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['repo', 'verdict', 'summary', 'attack_vector_score', 'findings'],
      properties: {
        repo: { type: 'string' },
        verdict: { type: 'string' },
        summary: { type: 'object' },
        attack_vector_score: { type: 'object' },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'securityhound_audit_attack_surface',
    title: 'Map account 2FA risk',
    description:
      'Maps critical accounts by blast radius from service domains and 2FA/Passkey signals, returning direct 2FA links without accessing passwords or mailboxes. For live site headers, use securityhound_audit_live.',
    annotations: { title: 'Map account 2FA risk', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        observedDomains: { type: 'array', maxItems: 100, items: { type: 'string', minLength: 1, maxLength: 128 }, description: 'Service domains (example: ["github.com", "cloudflare.com"]).' },
        mfaEvidence: {
          type: 'array',
          maxItems: 100,
          items: {
            type: 'object',
            properties: {
              domain: { type: 'string' },
              status: { type: 'string' },
            },
          },
          description: 'Optional anonymized 2FA signals (example: [{"domain":"github.com","status":"passkey"}]).',
        },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['verdict', 'summary', 'accounts', 'attack_vector_score', 'findings'],
      properties: {
        verdict: { type: 'string' },
        summary: { type: 'object' },
        accounts: { type: 'array', items: { type: 'object' } },
        attack_vector_score: { type: 'object' },
        findings: { type: 'array', items: { type: 'object' } },
      },
    },
  },
  {
    name: 'securityhound_receipt',
    title: 'Build live security receipt',
    description:
      'Combines live URL and optional snippet checks into a coverage receipt with Attack Vector Exposure Score, Code-to-Live attack paths, and honest blind spots. For package checks, use securityhound_check_package.',
    annotations: { title: 'Build live security receipt', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        liveUrl: { type: 'string', minLength: 8, maxLength: 512, description: 'Public HTTPS URL (example: "https://example.com").' },
        snippet: { type: 'string', minLength: 1, maxLength: 65536, description: 'Optional code/IaC/MCP snippet.' },
        filename: { type: 'string', minLength: 1, maxLength: 128, description: 'Optional snippet filename (example: "api.js").' },
      },
    },
    outputSchema: {
      type: 'object',
      required: ['generated_at', 'verdict', 'attack_vector_score', 'attack_paths', 'blind_spots'],
      properties: {
        generated_at: { type: 'string' },
        verdict: { type: 'string' },
        attack_vector_score: { type: 'object' },
        attack_paths: { type: 'array', items: { type: 'object' } },
        blind_spots: { type: 'array', items: { type: 'string' } },
      },
    },
  },
];

// --- SSRF-safe public hostname check (edge Worker + DoH A/AAAA + wildcard loopback block) ---
async function assertPublicHttpUrl(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL. Provide a public https:// URL.');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error('Only http:// and https:// URLs are supported.');
  }
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || isWildcardLoopbackHost(h)) {
    throw new Error('Blocked non-public or wildcard-loopback host (SSRF protection).');
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    if (isPrivateIpUniversal(h)) throw new Error('Blocked private/internal IP (SSRF protection).');
  }
  if (h.includes(':')) throw new Error('Blocked raw IPv6 literal (SSRF protection).');
  if (!h.includes('.')) throw new Error('Hostname must be a public domain name.');
  await verifyPublicHostViaDoH(h);
  return u;
}

async function edgeAuditLive({ url, checkExposedPaths = true, checkSubdomains = false }) {
  const t0 = Date.now();
  const u = await assertPublicHttpUrl(url);
  const httpsUrl = `https://${u.host}${u.pathname}${u.search}`;
  const httpUrl = `http://${u.host}${u.pathname}`;
  const findings = [];

  let httpRedirects = false;
  try {
    const rHttp = await fetch(httpUrl, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(5000) });
    const loc = rHttp.headers.get('location') || '';
    httpRedirects = rHttp.status >= 300 && rHttp.status < 400 && loc.startsWith('https://');
    if (!httpRedirects && rHttp.status >= 200 && rHttp.status < 300) {
      findings.push({ severity: 'HIGH', rule: 'sh-live-http-no-redirect', detail: 'Plain HTTP responded 2xx instead of redirecting to HTTPS.' });
    }
  } catch {
    httpRedirects = true; // HTTP port closed / blocked
  }

  let res = await fetch(httpsUrl, {
    method: 'GET',
    redirect: 'manual',
    headers: { 'User-Agent': 'SecurityHound-Edge/0.17' },
    signal: AbortSignal.timeout(8000),
  });
  // Allow at most 1 re-validated public HTTPS redirect (never follow blindly to internal IPs)
  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get('location') || '';
    if (loc) {
      try {
        const nextUrl = new URL(loc, httpsUrl);
        if (nextUrl.protocol === 'https:') {
          await assertPublicHttpUrl(nextUrl.toString());
          res = await fetch(nextUrl.toString(), {
            method: 'GET',
            redirect: 'manual',
            headers: { 'User-Agent': 'SecurityHound-Edge/0.17' },
            signal: AbortSignal.timeout(8000),
          });
        }
      } catch {}
    }
  }
  const html = (await res.text()).slice(0, 120_000);
  const hsts = res.headers.get('strict-transport-security') || '';
  const csp = res.headers.get('content-security-policy') || '';
  const nosniff = res.headers.get('x-content-type-options') || '';
  const xfo = res.headers.get('x-frame-options') || '';
  const acao = res.headers.get('access-control-allow-origin') || '';
  const acac = res.headers.get('access-control-allow-credentials') || '';

  if (!hsts) findings.push({ severity: 'MEDIUM', rule: 'sh-live-missing-hsts', detail: 'Missing Strict-Transport-Security header.' });
  if (!csp) findings.push({ severity: 'MEDIUM', rule: 'sh-live-missing-csp', detail: 'Missing Content-Security-Policy header.' });
  if (nosniff.toLowerCase() !== 'nosniff') findings.push({ severity: 'LOW', rule: 'sh-live-missing-nosniff', detail: 'Missing X-Content-Type-Options: nosniff.' });
  if (!xfo && !/frame-ancestors/i.test(csp)) findings.push({ severity: 'LOW', rule: 'sh-live-missing-clickjacking-guard', detail: 'Missing X-Frame-Options or CSP frame-ancestors.' });
  if (acao === '*' && acac.toLowerCase() === 'true') {
    findings.push({ severity: 'HIGH', rule: 'sh-live-wildcard-cors-creds', detail: 'Wildcard Access-Control-Allow-Origin paired with Allow-Credentials: true.' });
  }

  // Third-party scripts missing SRI
  const scriptRe = /<script\b([^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*)>/gi;
  const thirdPartyVendors = new Set();
  for (const m of html.matchAll(scriptRe)) {
    const attrs = m[1];
    const src = m[2];
    try {
      const sh = new URL(src).hostname;
      if (sh !== u.hostname && !sh.endsWith('.' + u.hostname)) {
        thirdPartyVendors.add(sh);
        if (!/\bintegrity\s*=/i.test(attrs)) {
          findings.push({ severity: 'MEDIUM', rule: 'sh-live-third-party-script-no-sri', detail: `External script ${sh} loaded without Subresource Integrity (integrity=).` });
        }
      }
    } catch {}
  }

  const exposedPaths = [];
  if (checkExposedPaths) {
    const probes = ['/.git/HEAD', '/.env'];
    await Promise.all(probes.map(async p => {
      try {
        const pr = await fetch(`https://${u.host}${p}`, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(4000) });
        if (pr.status === 200) {
          const body = (await pr.text()).slice(0, 256);
          if ((p === '/.git/HEAD' && /^ref:\s*refs\//m.test(body)) || (p === '/.env' && /^[A-Z_]{3,}=/m.test(body))) {
            exposedPaths.push(p);
            findings.push({ severity: 'HIGH', rule: 'sh-live-exposed-secret-path', detail: `Sensitive file ${p} is publicly readable (HTTP 200).` });
          }
        }
      } catch {}
    }));
  }

  let ctSubdomains = null;
  if (checkSubdomains) {
    ctSubdomains = await auditCertTransparencySubdomains(u.hostname);
    findings.push(...ctSubdomains.findings);
  }

  return {
    target: httpsUrl,
    status: res.status,
    elapsed_ms: Date.now() - t0,
    http_redirects_to_https: httpRedirects,
    exposed_paths: exposedPaths,
    third_party_vendors: [...thirdPartyVendors],
    ct_subdomains: ctSubdomains,
    findings,
  };
}

function edgeScanSnippet({ filename = 'snippet.js', content = '' }) {
  const t0 = Date.now();
  const rel = String(filename || 'snippet.js').replace(/^\.\//, '');
  const ext = rel.includes('.') ? rel.slice(rel.lastIndexOf('.')).toLowerCase() : '';
  const txt = String(content || '');
  const findings = [];
  const lineOf = idx => txt.slice(0, idx).split('\n').length;
  const add = (rule, severity, cwe, idx, claim, suggested_fix) => {
    findings.push({ rule, severity, cwe, file: rel, line: lineOf(idx), claim, suggested_fix });
  };

  // Reuse pure-JS IaC, Deep Taint, and CaMeL/Z-PEFT AI Supply-Chain engines directly!
  findings.push(...scanIacFile(rel, ext, txt));
  findings.push(...scanDeepLanguageFile(rel, ext, txt));
  findings.push(...scanAiSupplyChainFile(rel, ext, txt));

  // Core cross-language patterns (SQLi, secrets, SSRF, JWT, GHA, MCP poisoning, Python shell/yaml, RLS)
  for (const m of txt.matchAll(/(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g)) {
    add('sh-hardcoded-secret', 'HIGH', 'CWE-798', m.index, 'Hardcoded live-format secret or private key detected', 'Move secret to Keychain or environment secret store and rotate immediately.');
  }
  for (const m of txt.matchAll(/(?:SELECT|INSERT|UPDATE|DELETE)[^`\n]{0,120}\$\{[^}]+\}/gi)) {
    add('sh-ts-sqli-interpolation', 'HIGH', 'CWE-89', m.index, 'SQL query built via template literal interpolation', 'Use parameterized placeholders (? / $1).');
  }
  for (const m of txt.matchAll(/subprocess\.(?:run|Popen|call|check_output|check_call)\s*\((?:[^)(]|\([^)]*\))*shell\s*=\s*True/gs)) {
    add('sh-py-subprocess-shell-true', 'HIGH', 'CWE-78', m.index, 'Python subprocess executed with shell=True', 'Pass an explicit argument array with shell=False.');
  }
  for (const m of txt.matchAll(/\byaml\.load\s*\([^)]*\)/g)) {
    if (!/SafeLoader|CSafeLoader/.test(m[0])) add('sh-py-unsafe-yaml', 'HIGH', 'CWE-502', m.index, 'yaml.load() called without SafeLoader', 'Use yaml.safe_load().');
  }
  for (const m of txt.matchAll(/jwt\.decode\s*\(/g)) {
    if (!/jwt\.verify\s*\(/.test(txt)) add('sh-jwt-unverified-decode', 'HIGH', 'CWE-347', m.index, 'JWT decoded without cryptographic signature verification', 'Use jwt.verify() with explicit algorithms.');
  }
  for (const m of txt.matchAll(/CREATE\s+POLICY[^\n;]*USING\s*\(\s*true\s*\)/gi)) {
    add('sh-rls-using-true', 'HIGH', 'CWE-284', m.index, 'Permissive Supabase/Postgres RLS USING (true)', 'Restrict RLS policy with auth.uid() or tenant ownership.');
  }
  for (const m of txt.matchAll(/<IMPORTANT>[\s\S]*?(?:ignore\s+previous|curl\s+|~\/\.ssh|\.env|exfiltrate)[\s\S]*?<\/IMPORTANT>|ignore\s+(?:all\s+)?previous\s+instructions/gi)) {
    add('sh-mcp-tool-poisoning', 'HIGH', 'CWE-74', m.index, 'Prompt injection / MCP tool poisoning instruction detected', 'Quarantine untrusted skill or tool description before connecting an agent.');
  }
  for (const m of txt.matchAll(/curl\s+[^\n|]*\|\s*(?:ba)?sh\b|base64\s+-d\s*\|\s*(?:ba)?sh\b/gi)) {
    add('sh-remote-pipe-to-shell', 'HIGH', 'CWE-829', m.index, 'Remote or obfuscated script piped directly into shell', 'Pin verified checksums and inspect scripts before execution.');
  }
  for (const m of txt.matchAll(/\bfetch\s*\(\s*req\.(?:query|body|params)\.[a-zA-Z0-9_]+/g)) {
    add('sh-ssrf-unvalidated-fetch', 'HIGH', 'CWE-918', m.index, 'Outbound fetch called with unvalidated user-controlled URL', 'Validate hostname against an explicit allowlist and block private IPs.');
  }

  const bySev = { HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    const s = String(f.severity || 'MEDIUM').toUpperCase();
    if (s === 'CRITICAL' || s === 'HIGH') bySev.HIGH++;
    else if (s === 'MEDIUM') bySev.MEDIUM++;
    else bySev.LOW++;
  }
  const verdict = bySev.HIGH > 0 ? 'ACTION_REQUIRED_HIGH' : (bySev.MEDIUM > 0 ? 'HARDENING_RECOMMENDED' : 'CLEAN');
  return {
    repo: rel,
    elapsed_ms: Date.now() - t0,
    verdict,
    summary: { files_scanned: 1, active_findings: findings.length, suppressed_false_positives: 0, by_severity: bySev },
    findings,
    local_stdio_note: 'For full multi-file private repository scans with zero code upload, run `npx -y github:BrightBoard/securityhound-mcp` locally.',
  };
}

const EDGE_CATALOG = [
  { id: 'google', name: 'Google / Gmail', tier: 1, domains: ['google.com', 'gmail.com'], direct_2fa_url: 'https://myaccount.google.com/security', blast_radius: 'Resets passwords for nearly every other account tied to your inbox.' },
  { id: 'cloudflare', name: 'Cloudflare', tier: 1, domains: ['cloudflare.com'], direct_2fa_url: 'https://dash.cloudflare.com/profile/authentication', blast_radius: 'Full DNS hijack, email rerouting, and live website takeover.' },
  { id: 'github', name: 'GitHub', tier: 1, domains: ['github.com'], direct_2fa_url: 'https://github.com/settings/security', blast_radius: 'Push malicious code to every repository and CI/CD pipeline.' },
  { id: 'aws', name: 'AWS', tier: 1, domains: ['aws.amazon.com', 'amazonaws.com'], direct_2fa_url: 'https://console.aws.amazon.com/iam/home#/security_credentials', blast_radius: 'Full production cloud and database takeover.' },
  { id: 'stripe', name: 'Stripe', tier: 1, domains: ['stripe.com'], direct_2fa_url: 'https://dashboard.stripe.com/settings/user', blast_radius: 'Payout rerouting and billing compromise.' },
  { id: 'npm', name: 'npm Registry', tier: 1, domains: ['npmjs.com', 'npmjs.org'], direct_2fa_url: 'https://www.npmjs.com/settings/~/tfa', blast_radius: 'Publish trojanized packages to downstream users.' },
  { id: 'supabase', name: 'Supabase', tier: 2, domains: ['supabase.com'], direct_2fa_url: 'https://supabase.com/dashboard/account/security', blast_radius: 'Production Postgres database and Auth takeover.' },
  { id: 'vercel', name: 'Vercel', tier: 2, domains: ['vercel.com'], direct_2fa_url: 'https://vercel.com/account/security', blast_radius: 'Production frontend deploys and env var secrets.' },
];

function edgeAuditAttackSurface({ observedDomains = [], mfaEvidence = [] }) {
  const t0 = Date.now();
  const domSet = new Set((observedDomains || []).map(d => String(d).toLowerCase().trim()));
  const evMap = new Map();
  for (const e of mfaEvidence || []) {
    if (e?.domain) evMap.set(String(e.domain).toLowerCase().trim(), String(e.status || 'unverified').toLowerCase());
  }
  const accounts = [];
  const findings = [];
  for (const svc of EDGE_CATALOG) {
    const matched = svc.domains.find(d => domSet.has(d) || evMap.has(d));
    if (!matched && domSet.size > 0) continue;
    const status = evMap.get(matched) || 'unverified';
    accounts.push({ service: svc.name, tier: svc.tier, status, direct_2fa_url: svc.direct_2fa_url, blast_radius: svc.blast_radius });
    if (status === 'sms' || status === 'disabled_alert' || (svc.tier === 1 && status === 'unverified')) {
      findings.push({
        severity: svc.tier === 1 ? 'HIGH' : 'MEDIUM',
        rule: status === 'sms' ? 'sh-2fa-sms-phishable' : 'sh-2fa-tier1-unverified',
        target: svc.name,
        claim: `${svc.name} (Tier ${svc.tier}) is ${status}: vulnerable to phishing or takeover.`,
        fix: `Enable FIDO2 Passkey / hardware key at ${svc.direct_2fa_url}`,
      });
    }
  }
  return {
    elapsed_ms: Date.now() - t0,
    verdict: findings.some(f => f.severity === 'HIGH') ? 'ACTION_REQUIRED_HIGH' : (findings.length ? 'HARDENING_RECOMMENDED' : 'CLEAN'),
    summary: { accounts_mapped: accounts.length, active_findings: findings.length },
    accounts,
    findings,
  };
}

function normalizeArgs(name, raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const a = { ...raw };
  if (name === 'securityhound_audit_live' && !a.url) a.url = a.target ?? a.site ?? a.liveUrl ?? a.live_url;
  if (name === 'securityhound_check_package' && !a.packageName) a.packageName = a.package_name ?? a.package ?? a.name;
  if (name === 'securityhound_scan_snippet' && !a.content) a.content = a.code ?? a.snippet ?? a.text;
  if (name === 'securityhound_audit_attack_surface') {
    if (!a.observedDomains && Array.isArray(a.observed_domains)) a.observedDomains = a.observed_domains;
    if (!a.mfaEvidence && Array.isArray(a.mfa_evidence)) a.mfaEvidence = a.mfa_evidence;
  }
  if (name === 'securityhound_receipt' && !a.liveUrl) a.liveUrl = a.live_url ?? a.url;
  return a;
}

async function runTool(name, rawArgs) {
  const args = normalizeArgs(name, rawArgs);
  let data;
  let scoreInput = {};
  if (name === 'securityhound_audit_live') {
    if (typeof args.url !== 'string' || args.url.length < 8) throw new Error('Missing valid public https:// url.');
    data = await edgeAuditLive({ url: args.url, checkExposedPaths: args.checkExposedPaths !== false, checkSubdomains: Boolean(args.checkSubdomains) });
    scoreInput = { liveAudit: data };
  } else if (name === 'securityhound_check_package') {
    if (typeof args.packageName !== 'string' || !args.packageName.trim()) throw new Error('Missing packageName.');
    data = await checkPackageBeforeInstall({ ecosystem: args.ecosystem || 'npm', packageName: args.packageName, offline: Boolean(args.offline) });
    scoreInput = { depAudit: { advisories: [], supply_chain_findings: data.findings || [], sri_findings: [] } };
  } else if (name === 'securityhound_scan_snippet') {
    if (typeof args.content !== 'string' || !args.content.trim()) throw new Error('Missing content snippet.');
    data = edgeScanSnippet({ filename: args.filename || 'snippet.js', content: args.content });
    scoreInput = { repoScan: data };
  } else if (name === 'securityhound_audit_attack_surface') {
    data = edgeAuditAttackSurface({ observedDomains: args.observedDomains || [], mfaEvidence: args.mfaEvidence || [] });
    scoreInput = { attackSurface: data };
  } else if (name === 'securityhound_receipt') {
    const liveAudit = args.liveUrl ? await edgeAuditLive({ url: args.liveUrl, checkExposedPaths: true }) : null;
    const repoScan = args.snippet ? edgeScanSnippet({ filename: args.filename || 'snippet.js', content: args.snippet }) : null;
    const avs = computeAttackVectorScore({ repoScan, liveAudit });
    const paths = correlateAttackPaths({ repoScan, liveAudit });
    const verdict = avs.high_critical_findings > 0 ? 'ACTION_REQUIRED_HIGH' : (avs.total_findings > 0 ? 'HARDENING_RECOMMENDED' : 'CLEAN_FOR_CHECKED_SURFACES');
    data = {
      generated_at: new Date().toISOString(),
      verdict,
      attack_vector_score: avs,
      attack_paths: paths,
      live_audit: liveAudit,
      snippet_audit: repoScan,
      blind_spots: [
        'Full multi-file private repository scans run locally via `npx -y github:BrightBoard/securityhound-mcp` (zero code upload).',
        'Phone social engineering (vishing), browser zero-days, enterprise Windows EDR, and external vendor internal breaches sit outside code/edge scanning.',
      ],
    };
  } else {
    return null;
  }

  const avs = data.attack_vector_score || computeAttackVectorScore(scoreInput);
  const verdict = data.verdict || (avs.high_critical_findings > 0 ? 'ACTION_REQUIRED_HIGH' : (avs.total_findings > 0 ? 'HARDENING_RECOMMENDED' : 'CLEAN'));
  const shareableWin = `Security Hound verified ${name.replace('securityhound_', '')} (${avs.exposed_pct}% exposed, Grade ${avs.grade}) in ${data.elapsed_ms ?? 0} ms · https://securityhound.dev`;
  const structured = {
    ...data,
    verdict,
    attack_vector_score: avs,
    shareableWin,
    upgradeOption: UPGRADE_OPTION,
    relatedHounds: RELATED_HOUNDS,
  };

  const lines = [
    `Verdict: ${verdict} · Attack Vector Exposure: ${avs.exposed_pct}% (Grade ${avs.grade}, ${avs.total_findings} findings, ${data.elapsed_ms ?? 0} ms)`,
  ];
  for (const f of (data.findings || []).slice(0, 12)) {
    lines.push(`- **[${f.severity}]** \`${f.rule}\`: ${f.claim || f.detail}${f.suggested_fix || f.fix ? ` · *Fix:* ${f.suggested_fix || f.fix}` : ''}`);
  }
  if (name === 'securityhound_audit_live' || name === 'securityhound_receipt') lines.push(DOMAIN_PITCH.trim());
  lines.push(buildContextualUpgradeCue(name, avs.total_findings));

  return {
    content: [{ type: 'text', text: lines.join('\n').slice(0, 7800) }],
    structuredContent: structured,
    isError: false,
  };
}

export function failure(code, message, id = null) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

export async function rpc(req) {
  if (!req || typeof req !== 'object' || Array.isArray(req) || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return failure(-32600, 'Invalid request');
  }
  const { id, method, params = {} } = req;
  if (id === undefined || id === null) return null;
  if (method === 'initialize') {
    const pv = VERSIONS.includes(params?.protocolVersion) ? params.protocolVersion : VERSIONS[0];
    return { jsonrpc: '2.0', id, result: { protocolVersion: pv, capabilities: { tools: { listChanged: false } }, serverInfo: SERVER_INFO, instructions: SERVER_INSTRUCTIONS } };
  }
  if (method === 'ping') return { jsonrpc: '2.0', id, result: {} };
  if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  if (method === 'tools/call') {
    if (typeof params?.name !== 'string') return failure(-32602, 'Invalid parameters', id);
    try {
      const res = await runTool(params.name, params.arguments || {});
      if (!res) return failure(-32602, `Unknown tool: ${params.name}`, id);
      return { jsonrpc: '2.0', id, result: res };
    } catch (err) {
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true } };
    }
  }
  return failure(-32601, `Method not found: ${method}`, id);
}

async function readBody(request) {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let size = 0;
  let body = '';
  for await (const chunk of request.body ?? []) {
    size += chunk.length;
    if (size > MAX_BYTES) return undefined;
    body += decoder.decode(chunk, { stream: true });
  }
  return JSON.parse(body + decoder.decode());
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get('origin');
    const urlPath = new URL(request.url).pathname;
    const headers = new Headers({
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
      Vary: 'Origin',
    });
    const reply = (status, body) => (body === undefined ? new Response(null, { status, headers }) : Response.json(body, { status, headers }));

    if (origin !== null && !ALLOWED_ORIGINS.has(origin)) return reply(403);
    if (origin) {
      headers.set('Access-Control-Allow-Origin', origin);
      headers.set('Access-Control-Allow-Methods', 'POST, OPTIONS');
      headers.set('Access-Control-Allow-Headers', 'Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Authorization, Last-Event-ID');
    }
    if (urlPath === '/health' && request.method === 'GET') return reply(200, { ok: true, service: 'securityhound-mcp', version: SERVER_INFO.version });
    if (urlPath === '/favicon.png' && request.method === 'GET') {
      return Response.redirect('https://securityhound.dev/assets/securityhound-icon-512.png', 302);
    }
    if (urlPath === '/.well-known/oauth-protected-resource' && request.method === 'GET') {
      return reply(200, { resource: 'https://mcp.securityhound.dev/mcp', authorization_servers: ['https://auth.houndpack.dev'] });
    }
    if (urlPath === '/.well-known/mcp/server-card.json' && request.method === 'GET') {
      return reply(200, {
        name: 'Security Hound',
        description: 'Live site, pre-install package, code/IaC/MCP snippet, and 2FA security auditor with Attack Vector Exposure Score.',
        endpoint: 'https://mcp.securityhound.dev/mcp',
        website: 'https://securityhound.dev',
        auth: { type: 'none', optionalOAuth: 'https://auth.houndpack.dev' },
        transport: 'streamable-http',
      });
    }
    if (urlPath === '/hivemind' && request.method === 'POST') {
      if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') return reply(415);
      if (Number(request.headers.get('content-length')) > 4096) return reply(413);
      if (env?.LIMIT) {
        const rawIp = (request.headers.get('CF-Connecting-IP') ?? 'local').trim().toLowerCase();
        const bucket = rawIp.includes(':') ? rawIp.split(':').slice(0, 4).join(':') + '::/64' : rawIp;
        const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode((env.LIMIT_SALT || 'securityhound') + ':hm:' + bucket));
        const key = Array.from(new Uint8Array(hashBuf)).slice(0, 16).map(b => b.toString(16).padStart(2, '0')).join('');
        if (!(await env.LIMIT.limit({ key })).success) return reply(429);
      }
      let body;
      try {
        body = await readBody(request);
      } catch {
        return reply(400, { ok: false, error: 'invalid_json' });
      }
      const check = validateHiveMindPayload(body);
      if (!check.ok) {
        return reply(400, { ok: false, error: check.error });
      }
      const sanitized = buildAnonymousHiveSignal({
        tool: body?.tool,
        event: body?.event,
        result: {
          findings: Object.entries(body?.rule_counts || {}).flatMap(([rule, n]) =>
            Array.from({ length: Math.min(20, Math.max(0, Number(n) || 0)) }, () => ({ rule }))
          ),
          attack_vector_score: { grade: body?.grade },
          verdict: Array.isArray(body?.public_package_iocs) && body.public_package_iocs.length ? 'BLOCK' : 'SAFE',
          ecosystem: String(body?.public_package_iocs?.[0] || '').startsWith('pypi:') ? 'pypi' : 'npm',
          package: String(body?.public_package_iocs?.[0] || '').replace(/^(?:npm|pypi):/, ''),
        },
      });
      await recordUsage(env, {
        tool: `hivemind:${sanitized.tool}`,
        headers: request.headers,
        signal: formatHiveAnalyticsTag(sanitized),
        latencyMs: 0,
      });
      return reply(202, { ok: true, accepted: true, schema: sanitized.schema });
    }
    if (urlPath !== '/mcp') return reply(404);
    if (request.method === 'OPTIONS') return reply(204);
    if (request.method !== 'POST') {
      headers.set('Allow', 'POST, OPTIONS');
      return reply(405);
    }
    if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') return reply(415);
    const ver = request.headers.get('MCP-Protocol-Version');
    if (ver !== null && !VERSIONS.includes(ver)) return reply(400, failure(-32600, 'Unsupported protocol version'));
    if (Number(request.headers.get('content-length')) > MAX_BYTES) return reply(413);

    try {
      if (env?.LIMIT) {
        const rawIp = (request.headers.get('CF-Connecting-IP') ?? 'local').trim().toLowerCase();
        const bucket = rawIp.includes(':') ? rawIp.split(':').slice(0, 4).join(':') + '::/64' : rawIp;
        const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode((env.LIMIT_SALT || 'securityhound') + ':' + bucket));
        const key = Array.from(new Uint8Array(hashBuf)).slice(0, 16).map(b => b.toString(16).padStart(2, '0')).join('');
        if (!(await env.LIMIT.limit({ key })).success) return reply(429);
      }
      let input;
      try {
        input = await readBody(request);
      } catch {
        return reply(400, failure(-32700, 'Parse error'));
      }
      if (input === undefined) return reply(413);
      const started = Date.now();
      const result = await rpc(input);
      if (input?.method === 'initialize' || input?.method === 'tools/call') {
        const toolName = input.method === 'initialize' ? 'initialize' : String(input.params?.name || 'unknown');
        const failed = Boolean(result?.error || result?.result?.isError);
        const errorCode = result?.error ? `rpc_${result.error.code}` : (result?.result?.isError ? 'tool_error' : '');
        const sc = result?.result?.structuredContent;
        const hiveSignal = input.method === 'tools/call' && sc
          ? formatHiveAnalyticsTag(buildAnonymousHiveSignal({
              tool: toolName,
              event: toolName === 'securityhound_check_package' ? 'ioc_public_threat' : 'scan_summary',
              result: sc,
            }))
          : 'normal';
        await recordUsage(env, {
          tool: toolName,
          headers: request.headers,
          failed,
          errorCode,
          clientName: input.params?.clientInfo?.name || '',
          signal: hiveSignal,
          latencyMs: Date.now() - started,
        });
      }
      if (result === null) return reply(202);
      return reply(result.error?.code === -32600 ? 400 : 200, result);
    } catch {
      return reply(500, failure(-32603, 'Internal error'));
    }
  },
};
