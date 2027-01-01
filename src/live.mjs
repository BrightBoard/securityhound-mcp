import dns from 'node:dns/promises';
import net from 'node:net';

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    if (p[0] === 10 || p[0] === 127 || p[0] === 0) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    return low === '::1' || low === '::' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80') || low.startsWith('::ffff:127.') || low.startsWith('::ffff:10.') || low.startsWith('::ffff:192.168.');
  }
  return true;
}

async function assertPublicHttpsUrl(rawUrl) {
  const u = new URL(rawUrl);
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error('Only http:// and https:// URLs are supported.');
  }
  if (u.hostname === 'localhost' || u.hostname.endsWith('.local') || u.hostname.endsWith('.internal')) {
    throw new Error('Refused non-public hostname (SSRF protection).');
  }
  const addrs = await dns.lookup(u.hostname, { all: true });
  if (!addrs.length || addrs.some(a => isPrivateIp(a.address))) {
    throw new Error('Target resolves to a private or loopback IP address (SSRF protection).');
  }
  return u;
}

export function analyzeLiveHtml(htmlBody, hostname, cspHeader = '') {
  const findings = [];
  const thirdPartyScripts = [];
  const vendorSet = new Set();

  if (cspHeader) {
    const scriptDir = /(?:^|;)\s*script-src\s+([^;]+)/i.exec(cspHeader)?.[1] || /(?:^|;)\s*default-src\s+([^;]+)/i.exec(cspHeader)?.[1] || '';
    if (/(?:'unsafe-eval'|'unsafe-inline'|(?:^|\s)\*(?:\s|$))/i.test(scriptDir)) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'sh-live-weak-csp-script-src',
        detail: `Live CSP allows overly permissive script execution (${scriptDir.trim().slice(0, 100)})`,
      });
    }
  }

  if (htmlBody) {
    for (const m of htmlBody.matchAll(/<script\b([^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*)>/gi)) {
      const attrs = m[1];
      const src = m[2];
      try {
        const su = new URL(src);
        if (su.hostname.toLowerCase() !== hostname.toLowerCase()) {
          const hasSri = /\bintegrity\s*=\s*["']sha(?:256|384|512)-/i.test(attrs);
          vendorSet.add(su.hostname.toLowerCase());
          thirdPartyScripts.push({
            host: su.hostname.toLowerCase(),
            src: src.slice(0, 180),
            has_sri: hasSri,
          });
        }
      } catch {}
    }
    const noSriVendors = [...new Set(thirdPartyScripts.filter(s => !s.has_sri).map(s => s.host))];
    if (noSriVendors.length) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'sh-live-third-party-script-no-sri',
        detail: `Page loads ${thirdPartyScripts.filter(s => !s.has_sri).length} third-party script(s) without Subresource Integrity (SRI) from: ${noSriVendors.slice(0, 8).join(', ')}`,
      });
    }
  }

  const thirdPartyVendors = [...vendorSet].sort();
  const recommendedCsp = `default-src 'self'; script-src 'self'${thirdPartyVendors.length ? ' ' + thirdPartyVendors.map(h => `https://${h}`).join(' ') : ''}; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`;
  return { thirdPartyVendors, thirdPartyScripts, recommendedCsp, findings };
}

export async function auditDomainDns(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  const parts = host.split('.').filter(Boolean);
  const apex = parts.length >= 2 ? parts.slice(-2).join('.') : host;
  const dnsFindings = [];
  let spf = null;
  let dmarc = null;
  let caa = [];

  try {
    const txts = await dns.resolveTxt(apex);
    const flat = txts.map(chunks => chunks.join(''));
    spf = flat.find(t => /^v=spf1\b/i.test(t.trim())) || null;
  } catch {}

  try {
    const dmarcTxts = await dns.resolveTxt(`_dmarc.${apex}`);
    const flat = dmarcTxts.map(chunks => chunks.join(''));
    dmarc = flat.find(t => /^v=DMARC1\b/i.test(t.trim())) || null;
  } catch {}

  try {
    const caaRecs = await dns.resolveCaa(apex);
    caa = (caaRecs || []).map(r => `${r.critical ? 'critical ' : ''}${r.issue || r.issuewild || r.iodef || ''}`.trim()).filter(Boolean);
  } catch {}

  if (!spf) {
    dnsFindings.push({
      severity: 'MEDIUM',
      rule: 'sh-live-missing-spf',
      detail: `Domain ${apex} has no SPF record (v=spf1), increasing email spoofing risk`,
      fix: `Publish a TXT record on ${apex} (e.g. "v=spf1 -all" if the domain does not send email, or include only authorized senders).`,
    });
  } else if (/\+all\b/i.test(spf)) {
    dnsFindings.push({
      severity: 'HIGH',
      rule: 'sh-live-permissive-spf-all',
      detail: `Domain ${apex} publishes "+all" in SPF, allowing any server on the internet to spoof its email`,
      fix: 'Replace "+all" with "-all" (or "~all" during migration) in your SPF TXT record.',
    });
  }

  if (!dmarc) {
    dnsFindings.push({
      severity: 'MEDIUM',
      rule: 'sh-live-missing-dmarc',
      detail: `Domain ${apex} has no DMARC record (_dmarc.${apex}), leaving it exposed to invoice/CEO email spoofing`,
      fix: `Publish TXT "_dmarc.${apex}" with "v=DMARC1; p=reject; adkim=s; aspf=s" (or p=quarantine while rolling out).`,
    });
  } else if (/\bp\s*=\s*none\b/i.test(dmarc)) {
    dnsFindings.push({
      severity: 'LOW',
      rule: 'sh-live-weak-dmarc-none',
      detail: `Domain ${apex} DMARC policy is monitoring-only (p=none) and does not block spoofed mail`,
      fix: 'Upgrade DMARC policy from p=none to p=quarantine or p=reject once authorized senders are verified.',
    });
  }

  if (!caa.length) {
    dnsFindings.push({
      severity: 'LOW',
      rule: 'sh-live-missing-caa',
      detail: `Domain ${apex} has no DNS CAA record restricting which certificate authorities may issue TLS certs`,
      fix: `Add CAA records on ${apex} restricting issuance to your CA (e.g. letsencrypt.org / pki.goog / digicert.com).`,
    });
  }

  return { apex, spf, dmarc, caa, findings: dnsFindings };
}

export async function auditLiveTarget({ url, checkExposedPaths = true, checkDns = true }) {
  const parsed = await assertPublicHttpsUrl(url);
  const httpsBase = `https://${parsed.host}`;
  const findings = [];

  // 1. Check HTTPS root headers (passive GET with redirect: manual)
  const res = await fetch(`${httpsBase}${parsed.pathname || '/'}`, {
    method: 'GET',
    redirect: 'manual',
    signal: AbortSignal.timeout(10_000),
  });
  const hdrs = Object.fromEntries([...res.headers.entries()].map(([k, v]) => [k.toLowerCase(), v]));
  const isHtml = (hdrs['content-type'] || '').includes('text/html');
  let htmlBody = '';
  if (isHtml) {
    try { htmlBody = (await res.text()).slice(0, 500_000); } catch {}
  } else {
    try { await res.body?.cancel(); } catch {}
  }

  const required = ['strict-transport-security', 'x-content-type-options', 'referrer-policy'];
  if (isHtml) required.push('content-security-policy');
  const missingHeaders = required.filter(h => !hdrs[h]);
  for (const h of missingHeaders) {
    findings.push({
      severity: h === 'strict-transport-security' || h === 'content-security-policy' ? 'MEDIUM' : 'LOW',
      rule: `sh-live-missing-${h}`,
      detail: `Live response from ${httpsBase} is missing ${h}`,
    });
  }
  const cspHeader = hdrs['content-security-policy'] || '';
  if (isHtml && cspHeader && !/frame-ancestors/i.test(cspHeader) && !hdrs['x-frame-options']) {
    findings.push({
      severity: 'LOW',
      rule: 'sh-live-missing-anti-framing',
      detail: 'HTML response lacks both CSP frame-ancestors and X-Frame-Options (clickjacking risk)',
    });
  }
  const serverBanner = `${hdrs['server'] || ''} ${hdrs['x-powered-by'] || ''}`.trim();
  if (/(?:Microsoft-IIS\/(?:[6-8]\.\d|7\.5|8\.5)|PHP\/[57]\.\d|Apache\/2\.[02]\.|Exchange|ASP\.NET\s+[24]\.0)/i.test(serverBanner)) {
    findings.push({
      severity: 'HIGH',
      rule: 'sh-live-eol-server-header',
      detail: `Live host advertises End-of-Life or high-risk server software (${serverBanner.slice(0, 100)})`,
    });
  }

  // 1b. Map all live third-party <script> vendors, missing SRI & weak CSP (webshop supply-chain shield)
  let thirdPartyScripts = [];
  let thirdPartyVendors = [];
  let recommendedCsp = null;
  if (isHtml) {
    const htmlAnalysis = analyzeLiveHtml(htmlBody, parsed.hostname, cspHeader);
    thirdPartyScripts = htmlAnalysis.thirdPartyScripts;
    thirdPartyVendors = htmlAnalysis.thirdPartyVendors;
    recommendedCsp = htmlAnalysis.recommendedCsp;
    findings.push(...htmlAnalysis.findings);
  }

  // 2. Check plain HTTP -> HTTPS redirect
  let httpStatus = null;
  let httpRedirectsToHttps = null;
  try {
    const httpRes = await fetch(`http://${parsed.host}${parsed.pathname || '/'}`, {
      method: 'HEAD',
      redirect: 'manual',
      signal: AbortSignal.timeout(6_000),
    });
    httpStatus = httpRes.status;
    const loc = httpRes.headers.get('location') || '';
    httpRedirectsToHttps = httpStatus >= 300 && httpStatus < 400 && loc.startsWith('https://');
    if (httpStatus === 200) {
      findings.push({
        severity: 'MEDIUM',
        rule: 'sh-live-plain-http-200',
        detail: `Plain HTTP answered 200 instead of redirecting to HTTPS on http://${parsed.host}`,
      });
    }
  } catch {
    httpRedirectsToHttps = true; // port 80 closed
  }

  // 3. Check evil CORS reflection (passive header check)
  let corsEvilStatus = null;
  try {
    const evilRes = await fetch(`${httpsBase}${parsed.pathname || '/'}`, {
      method: 'HEAD',
      headers: { Origin: 'https://evil-cors-probe.invalid' },
      redirect: 'manual',
      signal: AbortSignal.timeout(6_000),
    });
    corsEvilStatus = evilRes.status;
    const acao = evilRes.headers.get('access-control-allow-origin');
    const acac = evilRes.headers.get('access-control-allow-credentials');
    if (acao === 'https://evil-cors-probe.invalid' && String(acac).toLowerCase() === 'true') {
      findings.push({
        severity: 'HIGH',
        rule: 'sh-live-reflected-cors-credentials',
        detail: 'Server reflects arbitrary Origin header with Access-Control-Allow-Credentials: true',
      });
    }
  } catch {}

  // 4. Passive HEAD probes for accidentally exposed config/repo files
  const exposed = [];
  if (checkExposedPaths) {
    for (const probePath of ['/.git/HEAD', '/.env', '/wrangler.toml']) {
      try {
        const pr = await fetch(`${httpsBase}${probePath}`, {
          method: 'HEAD',
          redirect: 'manual',
          signal: AbortSignal.timeout(5_000),
        });
        const ct = pr.headers.get('content-type') || '';
        if (pr.status === 200 && !ct.includes('text/html')) {
          exposed.push({ path: probePath, status: pr.status, content_type: ct });
          findings.push({
            severity: 'HIGH',
            rule: 'sh-live-exposed-file',
            detail: `Sensitive path ${probePath} returned HTTP 200 (${ct || 'unknown content-type'})`,
          });
        }
      } catch {}
    }
  }

  // 5. Passive DNS email-spoofing & certificate issuance posture (SPF, DMARC, CAA)
  let dnsPosture = null;
  if (checkDns) {
    dnsPosture = await auditDomainDns(parsed.hostname);
    findings.push(...dnsPosture.findings);
  }

  return {
    target: httpsBase,
    status: res.status,
    content_type: hdrs['content-type'] || null,
    http_status: httpStatus,
    http_redirects_to_https: httpRedirectsToHttps,
    cors_probe_status: corsEvilStatus,
    headers_present: {
      'strict-transport-security': hdrs['strict-transport-security'] || null,
      'content-security-policy': hdrs['content-security-policy'] || null,
      'x-content-type-options': hdrs['x-content-type-options'] || null,
      'x-frame-options': hdrs['x-frame-options'] || null,
      'referrer-policy': hdrs['referrer-policy'] || null,
    },
    dns_posture: dnsPosture ? {
      apex: dnsPosture.apex,
      spf: dnsPosture.spf,
      dmarc: dnsPosture.dmarc,
      caa: dnsPosture.caa,
    } : null,
    exposed_paths: exposed,
    server_banner: serverBanner || null,
    third_party_vendors: thirdPartyVendors,
    third_party_scripts: thirdPartyScripts,
    recommended_csp: recommendedCsp,
    findings,
    mode: 'passive_read_only',
  };
}
