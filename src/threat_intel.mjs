/**
 * Security Hound v0.17.0 — Privacy-Preserving Threat & Breach Intelligence + SSRF Fortress
 *
 * Pure JS (Web Crypto + fetch) so every check runs identically in:
 *   - Local Node.js MCP / CLI (zero source code or passwords leave machine)
 *   - Hosted Cloudflare Worker (`https://mcp.securityhound.dev/mcp`)
 *
 * Feeds & Privacy Guarantees:
 *   1. HIBP k-Anonymity Pwned Passwords (900M+ dark-web/stealer-log passwords):
 *      Computes SHA-1 locally, sends ONLY the first 5 hex characters with `Add-Padding: true`.
 *      Zero passwords and zero full hashes ever leave RAM.
 *   2. CISA KEV (Known Exploited Vulnerabilities):
 *      Live public JSON catalog of CVEs actively exploited in the wild & by ransomware groups.
 *   3. Certificate Transparency (`crt.sh`):
 *      Passive public CT log lookup for forgotten/exposed staging, admin, db, or dev subdomains.
 *   4. Universal SSRF Fortress (IPv4, IPv6, IPv4-mapped IPv6 decimal & hex, wildcard loopback DNS, DoH).
 */

const WILDCARD_LOOPBACK_SUFFIXES = [
  '.nip.io',
  '.sslip.io',
  '.xip.io',
  '.localtest.me',
  '.lvh.me',
  '.vcap.me',
  '.traefik.me',
  '.local',
  '.internal',
  '.localhost',
  '.home.arpa',
  '.burpcollaborator.net',
  '.oastify.com',
];

const RISKY_SUBDOMAIN_RE = /^(?:admin|staging|stage|dev|test|qa|uat|old|legacy|backup|bak|internal|intranet|db|database|sql|phpmyadmin|pgadmin|grafana|kibana|jenkins|gitlab|jira|confluence|vpn|rdp|ssh|ftp|sftp|mail-dev|sandbox|debug|metrics|prometheus|vault|secret)(?:[.-]|$)/i;

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const KEV_TTL_MS = 6 * 3600 * 1000;
let kevCache = { fetchedAt: 0, map: null };

export function isWildcardLoopbackHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!h || h === 'localhost' || h === 'ip6-localhost' || h === 'ip6-loopback') return true;
  if (WILDCARD_LOOPBACK_SUFFIXES.some(sfx => h === sfx.slice(1) || h.endsWith(sfx))) return true;
  // Block embedded loopback/metadata IPs in labels (e.g., 127-0-0-1.foo.bar, 169.254.169.254.evil.com)
  if (/(?:^|[.-])(127[.-]0[.-]0[.-]1|169[.-]254[.-]169[.-]254|10[.-]0[.-]0[.-]\d+|192[.-]168[.-]\d+[.-]\d+)(?:[.-]|$)/.test(h)) {
    return true;
  }
  return false;
}

function isPrivateIpv4Parts(p) {
  if (!Array.isArray(p) || p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  if (p[0] === 0 || p[0] === 10 || p[0] === 127) return true;
  if (p[0] === 169 && p[1] === 254) return true; // link-local / AWS+GCP+Azure IMDS
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true; // RFC1918
  if (p[0] === 192 && p[1] === 168) return true; // RFC1918
  if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true; // CGNAT / Tailscale
  if (p[0] === 192 && p[1] === 0 && (p[2] === 0 || p[2] === 2)) return true;
  if (p[0] === 198 && (p[1] === 18 || p[1] === 19)) return true; // benchmarking
  if (p[0] >= 224) return true; // multicast / reserved
  return false;
}

export function isPrivateIpUniversal(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  // Standard IPv4 dotted quad
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    return isPrivateIpv4Parts(ip.split('.').map(Number));
  }

  // IPv6 checks
  if (ip.includes(':')) {
    if (ip === '::' || ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') return true;
    // IPv4-mapped IPv6 dotted: ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:169.254.169.254
    const mappedDot = ip.match(/::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/) || ip.match(/:ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
    if (mappedDot) {
      return isPrivateIpv4Parts(mappedDot[1].split('.').map(Number));
    }
    // IPv4-mapped IPv6 hex (URL parser canonical form!): ::ffff:7f00:1 or ::ffff:a9fe:a9fe
    const mappedHex = ip.match(/(?:^|:)ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      return isPrivateIpv4Parts([(hi >> 8) & 255, hi & 255, (lo >> 8) & 255, lo & 255]);
    }
    // NAT64 well-known prefix 64:ff9b::/96
    if (ip.startsWith('64:ff9b:')) return true;
    // Unique local fc00::/7, link-local fe80::/10, multicast ff00::/8, documentation 2001:db8::/32
    if (/^(?:fc|fd|fe[89ab]|ff|2001:db8:)/i.test(ip)) return true;
    return false;
  }

  // Non-standard numeric IP representations (decimal/hex/octal) — always reject
  return true;
}

/**
 * Edge-compatible DNS-over-HTTPS A/AAAA verification (blocks DNS rebinding & nip.io/sslip.io).
 */
export async function verifyPublicHostViaDoH(hostname, fetchImpl = globalThis.fetch) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (isWildcardLoopbackHost(h)) {
    throw new Error('Blocked non-public or wildcard-loopback host (SSRF protection).');
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':')) {
    if (isPrivateIpUniversal(h)) throw new Error('Blocked private/internal IP (SSRF protection).');
    return { hostname: h, ips: [h] };
  }

  const ips = [];
  for (const qtype of ['A', 'AAAA']) {
    try {
      const r = await fetchImpl(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(h)}&type=${qtype}`, {
        headers: { accept: 'application/dns-json' },
        signal: AbortSignal.timeout(3000),
      });
      if (!r.ok) continue;
      const data = await r.json();
      for (const ans of data?.Answer || []) {
        if (ans && (ans.type === 1 || ans.type === 28) && typeof ans.data === 'string') {
          ips.push(ans.data.trim());
        }
      }
    } catch {}
  }

  if (ips.some(ip => isPrivateIpUniversal(ip))) {
    throw new Error('Target resolves to a private, loopback, or metadata IP address (SSRF protection).');
  }
  return { hostname: h, ips };
}

/**
 * Strict schema validation for POST /hivemind (rejects poisoned/arbitrary payloads with HTTP 400).
 */
const ALLOWED_HIVEMIND_TOOLS = new Set([
  'securityhound_scan_repo',
  'securityhound_audit_deps',
  'securityhound_audit_live',
  'securityhound_verify_fix',
  'securityhound_receipt',
  'securityhound_audit_mcp_config',
  'securityhound_test_tenant_isolation',
  'securityhound_audit_workstation',
  'securityhound_audit_attack_surface',
  'securityhound_check_package',
  'securityhound_verify_exploit_surface',
  'securityhound_audit_cloud',
  'securityhound_scan_snippet',
]);
const ALLOWED_HIVEMIND_EVENTS = new Set(['scan_summary', 'fix_verified', 'ioc_public_threat']);
const ALLOWED_HIVEMIND_KEYS = new Set([
  'schema', 'event', 'tool', 'findings_total', 'high_count', 'grade',
  'fix_verified', 'rule_counts', 'cwe_counts', 'languages', 'public_package_iocs',
]);
const SAFE_RULE_RE = /^sh-[a-z0-9-]{2,56}$/;
const SAFE_CWE_RE = /^CWE-\d{1,5}$/;
const SAFE_PUBLIC_IOC_RE = /^(?:npm|pypi):[a-z0-9][a-z0-9._-]{1,63}$/;

export function validateHiveMindPayload(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, error: 'body_must_be_object' };
  }
  if (body.schema !== 'sechound.hivemind.v1') {
    return { ok: false, error: 'unsupported_schema' };
  }
  for (const k of Object.keys(body)) {
    if (!ALLOWED_HIVEMIND_KEYS.has(k)) {
      return { ok: false, error: `disallowed_field:${k.slice(0, 32)}` };
    }
  }
  if (!ALLOWED_HIVEMIND_TOOLS.has(body.tool)) {
    return { ok: false, error: 'invalid_tool' };
  }
  if (body.event !== undefined && !ALLOWED_HIVEMIND_EVENTS.has(body.event)) {
    return { ok: false, error: 'invalid_event' };
  }
  if (body.rule_counts !== undefined) {
    if (!body.rule_counts || typeof body.rule_counts !== 'object' || Array.isArray(body.rule_counts)) {
      return { ok: false, error: 'invalid_rule_counts' };
    }
    const entries = Object.entries(body.rule_counts);
    if (entries.length > 50) return { ok: false, error: 'too_many_rules' };
    for (const [k, v] of entries) {
      if (!SAFE_RULE_RE.test(k) || !Number.isInteger(v) || v < 0 || v > 10000) {
        return { ok: false, error: 'invalid_rule_entry' };
      }
    }
  }
  if (body.cwe_counts !== undefined) {
    if (!body.cwe_counts || typeof body.cwe_counts !== 'object' || Array.isArray(body.cwe_counts)) {
      return { ok: false, error: 'invalid_cwe_counts' };
    }
    for (const [k, v] of Object.entries(body.cwe_counts)) {
      if (!SAFE_CWE_RE.test(k) || !Number.isInteger(v) || v < 0 || v > 10000) {
        return { ok: false, error: 'invalid_cwe_entry' };
      }
    }
  }
  if (body.public_package_iocs !== undefined) {
    if (!Array.isArray(body.public_package_iocs) || body.public_package_iocs.length > 10) {
      return { ok: false, error: 'invalid_public_package_iocs' };
    }
    for (const ioc of body.public_package_iocs) {
      if (typeof ioc !== 'string' || !SAFE_PUBLIC_IOC_RE.test(ioc)) {
        return { ok: false, error: 'invalid_package_ioc_format' };
      }
    }
  }
  return { ok: true };
}

/**
 * Have I Been Pwned k-Anonymity Pwned Passwords check (900M+ dark-web breached passwords).
 * Computes SHA-1 locally; ONLY sends first 5 hex chars with Add-Padding: true.
 */
async function sha1HexUpper(input) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(String(input)));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

export async function checkSha1KAnon(sha1Upper, fetchImpl = globalThis.fetch) {
  const clean = String(sha1Upper || '').trim().toUpperCase();
  if (!/^[0-9A-F]{40}$/.test(clean)) {
    throw new Error('Invalid SHA-1 hash format.');
  }
  const prefix = clean.slice(0, 5);
  const suffix = clean.slice(5);
  const res = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { 'Add-Padding': 'true', 'User-Agent': 'SecurityHound-kAnon/0.17' },
    signal: AbortSignal.timeout(4000),
  });
  if (!res.ok) {
    throw new Error(`HIBP range query returned HTTP ${res.status}`);
  }
  const text = await res.text();
  for (const line of text.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx < 0) continue;
    if (line.slice(0, idx).trim().toUpperCase() === suffix) {
      const count = parseInt(line.slice(idx + 1).trim(), 10) || 0;
      return {
        breached: count > 0,
        breach_count: count,
        source: 'hibp-pwned-passwords-k-anonymity',
        privacy: 'only-5-char-sha1-prefix-transmitted',
      };
    }
  }
  return {
    breached: false,
    breach_count: 0,
    source: 'hibp-pwned-passwords-k-anonymity',
    privacy: 'only-5-char-sha1-prefix-transmitted',
  };
}

export async function checkPasswordBreachKAnon(password, fetchImpl = globalThis.fetch) {
  const hash = await sha1HexUpper(password);
  return checkSha1KAnon(hash, fetchImpl);
}

/**
 * CISA Known Exploited Vulnerabilities (KEV) live catalog — flags CVEs actively exploited
 * in the wild & by ransomware groups. Cached 6 hours in memory.
 */
export async function fetchCisaKevCatalog(fetchImpl = globalThis.fetch) {
  const now = Date.now();
  if (kevCache.map && now - kevCache.fetchedAt < KEV_TTL_MS) {
    return kevCache.map;
  }
  try {
    const res = await fetchImpl(KEV_URL, {
      headers: { accept: 'application/json', 'User-Agent': 'SecurityHound-KEV/0.17' },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return kevCache.map || new Map();
    const json = await res.json();
    const map = new Map();
    for (const v of json?.vulnerabilities || []) {
      if (v?.cveID) {
        map.set(String(v.cveID).toUpperCase(), {
          cve: String(v.cveID).toUpperCase(),
          vendor: v.vendorProject || '',
          product: v.product || '',
          name: v.vulnerabilityName || '',
          date_added: v.dateAdded || '',
          due_date: v.dueDate || '',
          known_ransomware_use: v.knownRansomwareCampaignUse || 'Unknown',
          required_action: v.requiredAction || '',
        });
      }
    }
    kevCache = { fetchedAt: now, map };
    return map;
  } catch {
    return kevCache.map || new Map();
  }
}

export function annotateAdvisoriesWithKevMap(advisories, kevMap) {
  if (!Array.isArray(advisories) || !kevMap || kevMap.size === 0) {
    return { advisories: advisories || [], kev_matches: 0 };
  }
  let kevMatches = 0;
  const annotated = advisories.map(adv => {
    const ids = [adv.id, ...(Array.isArray(adv.aliases) ? adv.aliases : [])]
      .filter(Boolean)
      .map(s => String(s).toUpperCase());
    let hit = null;
    for (const id of ids) {
      if (kevMap.has(id)) {
        hit = kevMap.get(id);
        break;
      }
    }
    if (!hit) return adv;
    kevMatches++;
    return {
      ...adv,
      severity: 'CRITICAL',
      actively_exploited_kev: true,
      known_ransomware_use: hit.known_ransomware_use,
      kev_date_added: hit.date_added,
      kev_required_action: hit.required_action,
    };
  });
  return { advisories: annotated, kev_matches: kevMatches };
}

/**
 * Passive Certificate Transparency (`crt.sh`) lookup for forgotten/exposed shadow-IT subdomains.
 */
export async function auditCertTransparencySubdomains(hostname, fetchImpl = globalThis.fetch) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  const parts = host.split('.').filter(Boolean);
  const apex = parts.length >= 2 ? parts.slice(-2).join('.') : host;
  if (!apex || !apex.includes('.')) return { apex, total_subdomains: 0, risky_subdomains: [], findings: [], status: 'skipped' };

  try {
    const res = await fetchImpl(`https://crt.sh/?q=%25.${encodeURIComponent(apex)}&output=json`, {
      headers: { accept: 'application/json', 'User-Agent': 'SecurityHound-CT/0.17' },
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return { apex, total_subdomains: 0, risky_subdomains: [], findings: [], status: `http_${res.status}` };
    const rows = await res.json();
    const subs = new Set();
    for (const row of Array.isArray(rows) ? rows.slice(0, 600) : []) {
      const raw = String(row?.name_value || '');
      for (const line of raw.split('\n')) {
        const name = line.trim().toLowerCase().replace(/^\*\./, '');
        if (name && name.endsWith(`.${apex}`) && name !== apex && name !== `www.${apex}`) {
          subs.add(name);
        }
      }
    }
    const allSubs = [...subs].sort();
    const risky = allSubs.filter(sub => RISKY_SUBDOMAIN_RE.test(sub.slice(0, sub.length - apex.length - 1)));
    const findings = [];
    if (risky.length) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'sh-live-ct-exposed-shadow-subdomains',
        cwe: 'CWE-200',
        detail: `Public Certificate Transparency logs expose ${risky.length} sensitive/staging subdomain(s) under ${apex}: ${risky.slice(0, 8).join(', ')}`,
        fix: 'Verify these subdomains require public DNS/TLS; put admin/staging/dev surfaces behind VPN/Cloudflare Access and retire unused DNS records.',
      });
    }
    return {
      apex,
      status: 'checked',
      total_subdomains: allSubs.length,
      subdomains_sample: allSubs.slice(0, 20),
      risky_subdomains: risky.slice(0, 15),
      findings,
    };
  } catch {
    return { apex, total_subdomains: 0, risky_subdomains: [], findings: [], status: 'timeout_or_unavailable' };
  }
}
