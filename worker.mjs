const CLEAN_ROUTES = new Map([
  ['/', '/index.html'],
  ['/trust', '/trust.html'],
  ['/benchmarks', '/benchmarks.html'],
  ['/about', '/about.html'],
  ['/privacy', '/privacy.html'],
  ['/terms', '/terms.html'],
]);

function applySecurityHeaders(headers) {
  headers.set('strict-transport-security', 'max-age=31536000; includeSubDomains');
  headers.set('x-content-type-options', 'nosniff');
  headers.set('x-frame-options', 'DENY');
  headers.set('referrer-policy', 'no-referrer');
  headers.set('permissions-policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  headers.set(
    'content-security-policy',
    "default-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol === 'http:' || url.hostname === 'www.securityhound.dev') {
      url.hostname = 'securityhound.dev';
      url.protocol = 'https:';
      return Response.redirect(url.toString(), 301);
    }

    const mapped = CLEAN_ROUTES.get(url.pathname.replace(/\/+$/, '') || '/');
    let targetReq = request;
    if (mapped) {
      const nextUrl = new URL(url.toString());
      nextUrl.pathname = mapped;
      targetReq = new Request(nextUrl.toString(), request);
    }

    const res = await env.ASSETS.fetch(targetReq);
    const headers = new Headers(res.headers);
    applySecurityHeaders(headers);
    if (url.pathname.startsWith('/assets/')) {
      headers.set('cache-control', 'public, max-age=86400');
    } else if (url.pathname === '/.well-known/security.txt') {
      headers.set('content-type', 'text/plain; charset=utf-8');
    }
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  },
};
