/**
 * Safe Proof-of-Exploit Active Verifier (v0.11.0).
 * Closes the XBOW proof-based verification gap SAFELY (strictly opt-in, read-only, non-destructive):
 *   - Default: allows ONLY localhost / 127.0.0.1 / [::1] staging servers.
 *   - External URLs REQUIRE explicit authorized=true (--i-own-this-target).
 *   - HARD-BLOCKS cloud metadata (169.254.169.254), RFC1918 LANs, link-local, and
 *     Tailscale CGNAT (100.64.0.0/10) per Lesson #44 Zero-Hack-Back Law.
 *   - 5 non-destructive proof probes:
 *     1. CORS arbitrary origin + credentials reflection
 *     2. Reflected XSS inert canary in unescaped HTML
 *     3. Open redirect via common redirect parameters (redirect: 'manual')
 *     4. Exposed sensitive/debug endpoints (.env, .git/HEAD, /graphql introspection, /actuator/env)
 *     5. Optional JWT alg:none acceptance check on caller-supplied authPath
 */

import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

function isLoopbackHost(host) {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

export function isBlockedInternalIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip.startsWith('127.')) return false; // loopback handled explicitly
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10) return true; // RFC1918
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 169 && b === 254) return true; // AWS/GCP/Azure metadata & link-local
    if (a === 100 && b >= 64 && b <= 127) return true; // Tailscale CGNAT 100.64.0.0/10
    if (a === 0) return true;
    return false;
  }
  const low = ip.toLowerCase();
  if (low.startsWith('fe80:') || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('::ffff:169.254.') || low.startsWith('::ffff:10.') || low.startsWith('::ffff:192.168.') || low.startsWith('::ffff:100.')) {
    return true;
  }
  return false;
}

async function safeFetch(url, opts = {}, timeoutMs = 6000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { redirect: 'manual', signal: ctrl.signal, ...opts });
  } finally {
    clearTimeout(timer);
  }
}

function proofHash(obj) {
  return crypto.createHash('sha256').update(JSON.stringify(obj)).digest('hex').slice(0, 16);
}

export async function verifyExploitSurface({
  baseUrl,
  authorized = false,
  xssPaths = ['/search?q='],
  redirectPaths = ['/login?next='],
  authPath = null,
} = {}) {
  const t0 = Date.now();
  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error(`Invalid target URL: ${baseUrl}`);
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Only http:// and https:// targets are permitted.');
  }

  const loopback = isLoopbackHost(parsed.hostname);
  if (!loopback && !authorized) {
    throw new Error(
      `Refused active probe on non-localhost target (${parsed.hostname}). ` +
      'Pass authorized=true (CLI: --i-own-this-target) to confirm written authorization.'
    );
  }

  if (!loopback) {
    if (net.isIP(parsed.hostname)) {
      if (isBlockedInternalIp(parsed.hostname)) {
        throw new Error(`Blocked internal/metadata/Tailscale IP target: ${parsed.hostname}`);
      }
    } else {
      const addrs = await dns.lookup(parsed.hostname, { all: true }).catch(() => []);
      if (!addrs.length) throw new Error(`Could not resolve target host: ${parsed.hostname}`);
      for (const a of addrs) {
        if (isBlockedInternalIp(a.address) || a.address.startsWith('127.') || a.address === '::1') {
          throw new Error(`Target host ${parsed.hostname} resolves to blocked private/internal IP (${a.address}).`);
        }
      }
    }
  }

  const origin = parsed.origin;
  const proven = [];
  const probesRun = [];

  // Probe 1: CORS arbitrary origin + credentials reflection
  probesRun.push('cors_credential_reflection');
  try {
    const evilOrigin = 'https://evil-probe.invalid';
    const r = await safeFetch(parsed.href, { headers: { Origin: evilOrigin } });
    const acao = r.headers.get('access-control-allow-origin') || '';
    const acac = (r.headers.get('access-control-allow-credentials') || '').toLowerCase();
    if ((acao === evilOrigin || acao === '*') && acac === 'true') {
      const ev = { probe: 'cors_credential_reflection', url: parsed.href, status: r.status, acao, acac };
      proven.push({
        rule: 'sh-verify-cors-credentials',
        severity: 'HIGH',
        cwe: 'CWE-942',
        target: parsed.href,
        claim: `Proven CORS bypass: server reflected Origin "${acao}" with Access-Control-Allow-Credentials: true.`,
        proof_sha256: proofHash(ev),
        evidence: ev,
        suggested_fix: 'Validate Origin against an explicit allowlist before setting Access-Control-Allow-Origin and Access-Control-Allow-Credentials.',
      });
    }
  } catch {}

  // Probe 2: Reflected XSS inert canary
  const canary = `shcanary${crypto.randomBytes(4).toString('hex')}`;
  const xssPayload = `${canary}"<>`;
  for (const xp of (xssPaths || []).slice(0, 4)) {
    probesRun.push(`reflected_xss:${xp}`);
    try {
      const u = xp.startsWith('http') ? xp : `${origin}${xp.startsWith('/') ? '' : '/'}${xp}${encodeURIComponent(xssPayload)}`;
      const r = await safeFetch(u);
      const ct = (r.headers.get('content-type') || '').toLowerCase();
      if (ct.includes('text/html')) {
        const body = (await r.text()).slice(0, 65536);
        if (body.includes(xssPayload)) {
          const ev = { probe: 'reflected_xss', path: xp, status: r.status, unescaped_canary_reflected: true };
          proven.push({
            rule: 'sh-verify-reflected-xss',
            severity: 'HIGH',
            cwe: 'CWE-79',
            target: `${origin}${xp}`,
            claim: `Proven reflected XSS: unescaped HTML canary (${xssPayload}) reflected verbatim in text/html response.`,
            proof_sha256: proofHash(ev),
            evidence: ev,
            suggested_fix: 'HTML-escape all dynamic values before rendering in HTML and enforce a strict Content-Security-Policy.',
          });
        }
      }
    } catch {}
  }

  // Probe 3: Open redirect (redirect: 'manual', never follows external redirects)
  for (const rp of (redirectPaths || []).slice(0, 4)) {
    probesRun.push(`open_redirect:${rp}`);
    try {
      const evilTarget = 'https://evil-probe.invalid/landing';
      const u = `${origin}${rp.startsWith('/') ? '' : '/'}${rp}${encodeURIComponent(evilTarget)}`;
      const r = await safeFetch(u);
      const loc = r.headers.get('location') || '';
      if (r.status >= 300 && r.status < 400 && (loc.startsWith(evilTarget) || loc.startsWith('//evil-probe.invalid'))) {
        const ev = { probe: 'open_redirect', path: rp, status: r.status, location: loc };
        proven.push({
          rule: 'sh-verify-open-redirect',
          severity: 'HIGH',
          cwe: 'CWE-601',
          target: `${origin}${rp}`,
          claim: `Proven open redirect: ${rp} issued HTTP ${r.status} to external host (${loc}).`,
          proof_sha256: proofHash(ev),
          evidence: ev,
          suggested_fix: 'Allow only relative same-origin redirect paths (starting with single "/" and not "//") or an explicit host allowlist.',
        });
      }
    } catch {}
  }

  // Probe 4: Exposed sensitive / debug / GraphQL introspection endpoints
  const sensitiveChecks = [
    { path: '/.env', rule: 'sh-verify-exposed-env', cwe: 'CWE-200', test: (t) => /^[A-Z0-9_]{3,}=.+$/m.test(t) && !/<html/i.test(t) },
    { path: '/.git/HEAD', rule: 'sh-verify-exposed-git', cwe: 'CWE-200', test: (t) => /^ref:\s*refs\//m.test(t) },
    { path: '/actuator/env', rule: 'sh-verify-spring-actuator', cwe: 'CWE-200', test: (t) => /"propertySources"|"activeProfiles"/.test(t) },
    { path: '/debug/pprof/', rule: 'sh-verify-go-pprof', cwe: 'CWE-200', test: (t) => /Types of profiles available|goroutine/.test(t) },
  ];
  for (const sc of sensitiveChecks) {
    probesRun.push(`exposed:${sc.path}`);
    try {
      const r = await safeFetch(`${origin}${sc.path}`);
      if (r.status === 200) {
        const body = (await r.text()).slice(0, 16384);
        if (sc.test(body)) {
          const ev = { probe: sc.rule, path: sc.path, status: r.status, body_sha256: proofHash(body) };
          proven.push({
            rule: sc.rule,
            severity: 'HIGH',
            cwe: sc.cwe,
            target: `${origin}${sc.path}`,
            claim: `Proven sensitive endpoint exposure at ${sc.path} (HTTP 200 with verified marker).`,
            proof_sha256: proofHash(ev),
            evidence: ev,
            suggested_fix: `Block external access to ${sc.path} at the reverse proxy/CDN and disable debug endpoints in production.`,
          });
        }
      }
    } catch {}
  }

  // Probe 4b: GraphQL introspection check
  probesRun.push('graphql_introspection');
  try {
    const r = await safeFetch(`${origin}/graphql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: '{ __schema { queryType { name } } }' }),
    });
    if (r.status === 200) {
      const body = (await r.text()).slice(0, 16384);
      if (/"__schema"/.test(body) && /"queryType"/.test(body)) {
        const ev = { probe: 'graphql_introspection', path: '/graphql', status: r.status };
        proven.push({
          rule: 'sh-verify-graphql-introspection',
          severity: 'MEDIUM',
          cwe: 'CWE-200',
          target: `${origin}/graphql`,
          claim: 'Proven GraphQL schema introspection enabled publicly on /graphql.',
          proof_sha256: proofHash(ev),
          evidence: ev,
          suggested_fix: 'Disable GraphQL introspection in production environments.',
        });
      }
    }
  } catch {}

  // Probe 5: Optional JWT alg:none acceptance on authPath
  if (authPath) {
    probesRun.push(`jwt_alg_none:${authPath}`);
    try {
      const h64 = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
      const p64 = Buffer.from(JSON.stringify({ sub: 'probe', role: 'admin', exp: Math.floor(Date.now() / 1000) + 300 })).toString('base64url');
      const unsignedJwt = `${h64}.${p64}.`;
      const r = await safeFetch(`${origin}${authPath.startsWith('/') ? '' : '/'}${authPath}`, {
        headers: { Authorization: `Bearer ${unsignedJwt}` },
      });
      if (r.status === 200) {
        const ev = { probe: 'jwt_alg_none', path: authPath, status: r.status };
        proven.push({
          rule: 'sh-verify-jwt-alg-none',
          severity: 'CRITICAL',
          cwe: 'CWE-347',
          target: `${origin}${authPath}`,
          claim: `Proven JWT alg:none bypass: ${authPath} returned HTTP 200 for an unsigned token.`,
          proof_sha256: proofHash(ev),
          evidence: ev,
          suggested_fix: 'Enforce explicit allowed JWT signing algorithms (e.g. RS256/EdDSA) and reject alg:none.',
        });
      }
    } catch {}
  }

  return {
    target: parsed.href,
    elapsed_ms: Date.now() - t0,
    authorized_mode: loopback ? 'localhost_auto' : 'explicit_authorized',
    probes_run: probesRun,
    summary: {
      verdict: proven.length ? 'EXPLOITABLE_PROOFS_FOUND' : 'NO_PROVEN_EXPLOITS',
      active_findings: proven.length,
      by_severity: {
        CRITICAL: proven.filter(x => x.severity === 'CRITICAL').length,
        HIGH: proven.filter(x => x.severity === 'HIGH').length,
        MEDIUM: proven.filter(x => x.severity === 'MEDIUM').length,
      },
    },
    findings: proven,
    blind_spots: [
      'Safe read-only active verification tests CORS reflection, reflected XSS canary, open redirect, exposed debug/GraphQL endpoints, and optional JWT alg:none.',
      'Does not run destructive mutations, credential brute force, or full business-logic penetration testing.',
    ],
  };
}
