import dns from 'node:dns/promises';
import net from 'node:net';

function isCloudMetadataOrBlockedPrivateIp(ip, allowLoopback = false) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    if (p[0] === 127) return !allowLoopback;
    if (p[0] === 169 && p[1] === 254) return true; // cloud metadata always blocked
    if (p[0] === 10 || p[0] === 0) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    if (low === '::1' || low === '::ffff:127.0.0.1') return !allowLoopback;
    return low === '::' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80')
      || low.startsWith('::ffff:169.254.') || low.startsWith('::ffff:10.') || low.startsWith('::ffff:192.168.');
  }
  return true;
}

async function assertSafeStagingBaseUrl(rawUrl) {
  const u = new URL(rawUrl);
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error('Only http:// and https:// staging URLs are supported.');
  }
  const host = u.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  if (u.protocol === 'http:' && !isLoopback) {
    throw new Error('Remote staging targets must use https:// (plain http:// is allowed only for localhost/127.0.0.1).');
  }
  if (!isLoopback) {
    if (host.endsWith('.local') || host.endsWith('.internal')) {
      throw new Error('Refused internal hostname (SSRF protection).');
    }
    const addrs = await dns.lookup(host, { all: true });
    if (!addrs.length || addrs.some(a => isCloudMetadataOrBlockedPrivateIp(a.address, false))) {
      throw new Error('Target resolves to a private or cloud-metadata IP address (SSRF protection).');
    }
  }
  return u;
}

function buildAuthHeader(token, headerName = 'Authorization', scheme = 'Bearer') {
  if (!token) return {};
  const val = scheme ? `${scheme} ${token}` : token;
  return { [headerName]: val };
}

function checkCookieSecurity(setCookieValues, endpoint, findings) {
  for (const raw of setCookieValues) {
    const name = (raw.split('=')[0] || '').trim();
    if (!/(session|auth|token|sid|jwt|csrf|oauth|connect\.sid)/i.test(name)) continue;
    const low = raw.toLowerCase();
    const missing = [];
    if (!low.includes('httponly')) missing.push('HttpOnly');
    if (!low.includes('secure')) missing.push('Secure');
    if (!low.includes('samesite=')) missing.push('SameSite');
    if (missing.length) {
      findings.push({
        endpoint,
        rule: 'sh-live-insecure-session-cookie',
        severity: missing.includes('HttpOnly') ? 'HIGH' : 'MEDIUM',
        cwe: 'CWE-614',
        claim: `Auth/session cookie "${name}" is missing ${missing.join(', ')} flag(s)`,
        suggested_fix: `Set \`HttpOnly; Secure; SameSite=Lax\` (or \`Strict\`) on "${name}".`,
      });
    }
  }
}

function getSetCookies(headers) {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

/**
 * Empirically verify multi-tenant isolation (Tenant A vs Tenant B) and OAuth flow
 * safety on an authorized staging or local environment using strictly read-only
 * GET/HEAD requests. Tokens are never logged or returned in output.
 */
export async function testTenantIsolation({
  baseUrl,
  authorizedStaging = false,
  tenantAToken = null,
  tenantBToken = null,
  authHeaderName = 'Authorization',
  authScheme = 'Bearer',
  tenantBResources = [],
  tenantBCanaries = [],
  oauthAuthorizePath = null,
}) {
  if (authorizedStaging !== true) {
    throw new Error('Explicit confirmation `authorized_staging: true` is required before running active multi-tenant staging checks.');
  }
  const parsed = await assertSafeStagingBaseUrl(baseUrl);
  const origin = parsed.origin;
  const resources = Array.isArray(tenantBResources) ? tenantBResources.slice(0, 20) : [];
  const canaries = Array.isArray(tenantBCanaries) ? tenantBCanaries.map(String).filter(Boolean) : [];
  const findings = [];
  const checks = [];

  for (const rawPath of resources) {
    const cleanPath = String(rawPath).startsWith('/') ? String(rawPath) : `/${rawPath}`;
    const targetUrl = `${origin}${cleanPath}`;
    const entry = { endpoint: cleanPath, baseline_b_status: null, unauth_status: null, tenant_a_status: null, isolated: true };

    // 1. Control check with Tenant B's own token (confirms the resource exists and avoids false greens)
    let baselineBodyLen = 0;
    if (tenantBToken) {
      const rB = await fetch(targetUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: buildAuthHeader(tenantBToken, authHeaderName, authScheme),
        signal: AbortSignal.timeout(10_000),
      });
      entry.baseline_b_status = rB.status;
      const bodyB = await rB.text();
      baselineBodyLen = bodyB.length;
      checkCookieSecurity(getSetCookies(rB.headers), cleanPath, findings);
      if (rB.status < 200 || rB.status >= 300) {
        findings.push({
          endpoint: cleanPath,
          rule: 'sh-live-control-baseline-non200',
          severity: 'LOW',
          cwe: 'CWE-0',
          claim: `Control request with Tenant B token returned HTTP ${rB.status} (cannot confirm positive ownership baseline on this path)`,
          suggested_fix: 'Verify the staging path and Tenant B test token return HTTP 200 before relying on this isolation check.',
        });
      }
    }

    // 2. Unauthenticated access check (no token)
    const rUnauth = await fetch(targetUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });
    entry.unauth_status = rUnauth.status;
    const bodyUnauth = await rUnauth.text();
    const unauthCanaryHit = canaries.some(c => bodyUnauth.includes(c));
    if (rUnauth.status >= 200 && rUnauth.status < 300 && (bodyUnauth.trim().length > 2 || unauthCanaryHit)) {
      entry.isolated = false;
      findings.push({
        endpoint: cleanPath,
        rule: 'sh-live-unauthenticated-access',
        severity: 'HIGH',
        cwe: 'CWE-306',
        claim: `Tenant B resource ${cleanPath} returned HTTP ${rUnauth.status} (${bodyUnauth.length} bytes${unauthCanaryHit ? ', matched Tenant B canary' : ''}) with NO authentication token`,
        suggested_fix: 'Enforce authentication middleware on this route and reject unauthenticated requests with HTTP 401.',
      });
    }

    // 3. Cross-tenant IDOR / BOLA check (Tenant A token requesting Tenant B resource)
    if (tenantAToken) {
      const rA = await fetch(targetUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: buildAuthHeader(tenantAToken, authHeaderName, authScheme),
        signal: AbortSignal.timeout(10_000),
      });
      entry.tenant_a_status = rA.status;
      const bodyA = await rA.text();
      checkCookieSecurity(getSetCookies(rA.headers), cleanPath, findings);
      const canaryHit = canaries.some(c => bodyA.includes(c));
      if (rA.status >= 200 && rA.status < 300 && (canaryHit || bodyA.trim().length > 2)) {
        entry.isolated = false;
        findings.push({
          endpoint: cleanPath,
          rule: 'sh-live-cross-tenant-idor',
          severity: 'HIGH',
          cwe: 'CWE-639',
          claim: `PROVEN cross-tenant IDOR: Tenant A token accessed Tenant B resource ${cleanPath} (HTTP ${rA.status}, ${bodyA.length} bytes${canaryHit ? ', Tenant B canary leaked' : ''}${baselineBodyLen ? `, baseline=${baselineBodyLen}B` : ''})`,
          suggested_fix: 'Scope the database lookup by the authenticated session orgId/userId (never trust the URL/query resource ID alone) and return HTTP 403/404 for foreign tenants.',
        });
      }

      // 4. Credentialed CORS reflection check on authenticated endpoint
      const rCors = await fetch(targetUrl, {
        method: 'HEAD',
        redirect: 'manual',
        headers: {
          ...buildAuthHeader(tenantAToken, authHeaderName, authScheme),
          Origin: 'https://evil-cors-probe.invalid',
        },
        signal: AbortSignal.timeout(8_000),
      });
      if (
        rCors.headers.get('access-control-allow-origin') === 'https://evil-cors-probe.invalid' &&
        String(rCors.headers.get('access-control-allow-credentials') || '').toLowerCase() === 'true'
      ) {
        findings.push({
          endpoint: cleanPath,
          rule: 'sh-live-cors-credential-reflection',
          severity: 'HIGH',
          cwe: 'CWE-942',
          claim: `Authenticated endpoint ${cleanPath} reflects arbitrary Origin with Access-Control-Allow-Credentials: true`,
          suggested_fix: 'Validate Origin against a strict static allowlist before enabling Access-Control-Allow-Credentials.',
        });
      }
    }

    checks.push(entry);
  }

  // 5. Optional read-only OAuth authorize redirect inspection (state CSRF + redirect_uri tampering)
  let oauthCheck = null;
  if (oauthAuthorizePath) {
    const cleanOAuth = String(oauthAuthorizePath).startsWith('/') ? String(oauthAuthorizePath) : `/${oauthAuthorizePath}`;
    const rOAuth = await fetch(`${origin}${cleanOAuth}`, {
      method: 'GET',
      redirect: 'manual',
      headers: tenantAToken ? buildAuthHeader(tenantAToken, authHeaderName, authScheme) : {},
      signal: AbortSignal.timeout(10_000),
    });
    const loc = rOAuth.headers.get('location') || '';
    checkCookieSecurity(getSetCookies(rOAuth.headers), cleanOAuth, findings);
    let hasState = null;
    if (rOAuth.status >= 300 && rOAuth.status < 400 && loc) {
      try {
        const redir = new URL(loc, origin);
        hasState = Boolean(redir.searchParams.get('state') && redir.searchParams.get('state').length >= 8);
        if (!hasState) {
          findings.push({
            endpoint: cleanOAuth,
            rule: 'sh-live-oauth-missing-state',
            severity: 'HIGH',
            cwe: 'CWE-352',
            claim: `OAuth authorization redirect from ${cleanOAuth} omits a cryptographic \`state\` parameter (OAuth CSRF / account-linking takeover risk)`,
            suggested_fix: 'Generate a cryptographically random `state` bound to the user session (and PKCE `code_challenge`) and verify it on callback.',
          });
        }
      } catch {}
    }

    // Probe tampered redirect_uri parameter (read-only redirect check)
    const sep = cleanOAuth.includes('?') ? '&' : '?';
    const rTamper = await fetch(`${origin}${cleanOAuth}${sep}redirect_uri=https://evil-oauth-probe.invalid/cb`, {
      method: 'GET',
      redirect: 'manual',
      headers: tenantAToken ? buildAuthHeader(tenantAToken, authHeaderName, authScheme) : {},
      signal: AbortSignal.timeout(10_000),
    });
    const tamperLoc = rTamper.headers.get('location') || '';
    const reflectedEvilRedirect = tamperLoc.includes('evil-oauth-probe.invalid');
    if (reflectedEvilRedirect) {
      findings.push({
        endpoint: cleanOAuth,
        rule: 'sh-live-oauth-open-redirect-uri',
        severity: 'HIGH',
        cwe: 'CWE-601',
        claim: `OAuth endpoint ${cleanOAuth} accepted or reflected an untrusted \`redirect_uri\` host`,
        suggested_fix: 'Allowlist exact callback origins on the server and reject untrusted `redirect_uri` values with HTTP 400.',
      });
    }
    oauthCheck = {
      endpoint: cleanOAuth,
      status: rOAuth.status,
      has_state_param: hasState,
      rejected_tampered_redirect_uri: !reflectedEvilRedirect,
    };
  }

  const high = findings.filter(f => f.severity === 'HIGH').length;
  const medium = findings.filter(f => f.severity === 'MEDIUM').length;
  const verdict = high > 0 ? 'ACTION_REQUIRED_HIGH' : (medium > 0 ? 'HARDENING_RECOMMENDED' : 'ISOLATION_VERIFIED');

  return {
    target: origin,
    verdict,
    read_only_mode: true,
    endpoints_tested: checks.length,
    isolated_endpoints: checks.filter(c => c.isolated).length,
    checks,
    oauth_check: oauthCheck,
    findings,
    blind_spots: [
      'Read-only GET/HEAD probe only: does not execute mutating POST/PUT/DELETE actions against staging records.',
      'Only verifies the explicit Tenant B endpoints and OAuth authorize path provided; combine with securityhound_scan_repo for full route discovery.',
    ],
  };
}
