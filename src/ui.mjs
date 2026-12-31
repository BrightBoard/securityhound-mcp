// Unified Security Hound Brand UI — MCP App Widget + Printable Executive PDF/HTML Report
// Strict zero-CDN, inline engraved Security Hound crest, dark/light prefers-color-scheme

const MARK_LIGHT_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 128" width="44" height="35" aria-hidden="true"><path fill="#111419" d="M6 119c13-13 25-29 29-49l-8 6 9-18-9 5c6-14 14-29 27-40C69 9 84 8 97 14l11 6 7 10 18 4 19-1 4 5-4 12-16 6-10-1-8 7-15-1-9-4-10 6-13 24-7 21 7 6-23 6 3-7-17 6 4-8-24 9z"/><path fill="#ffffff" d="M96 27l12 5-6 3-6-2 5-1zM127 38l19-1-5 2-13 1zM100 49q12 6 27-2l14-2-12 5q-17 9-29-1z"/><path fill="#ffffff" d="M74 22c-8 3-12 12-13 23-1 14-2 21-10 30 9 2 18-3 25-13 8-12 9-25 5-35 2 14-1 24-8 34-5 7-11 11-17 12 6-9 7-16 8-28s4-19 10-23z"/><g stroke="#ffffff" stroke-linecap="round" fill="none"><path stroke-width="1.5" d="M90 18q6 1 12 6M85 20q6 0 10 3M59 27q-10 9-14 24M55 36q-7 9-9 18M50 46l-6 13M74 37q2 15-8 28M70 43q0 10-5 17M88 47q-1 7-5 12M31 101l-9 12M39 99l-10 13M46 99l-9 12M53 99l-8 10M60 98l-7 9"/><path stroke-width="4" d="M31 80q16 11 41 12"/><path stroke-width="1.5" d="M33 76q16 11 41 12"/></g><path fill="#c8372d" stroke="#ffffff" stroke-width="1.1" d="m68 89 2.3 5.7 6.3.3-5 4 1.6 6.1-5.2-3.5-5.2 3.5 1.6-6.1-5-4 6.3-.3z"/><g transform="rotate(-9 130 54)" stroke-linejoin="round"><path fill="#111419" stroke="#ffffff" stroke-width="2" d="M130 52q9 6 21 7v12q0 20-21 30-21-10-21-30V59q12-1 21-7Z"/><path fill="#c8372d" stroke="#ffffff" stroke-width="1.5" d="M130 57q7 4 16.5 6v8q0 16.5-16.5 25-16.5-8.5-16.5-25v-8q9.5-2 16.5-6Z"/><path fill="#ffffff" d="M127.5 76.5a5.5 5.5 0 1 1 5 0L135 85h-10Z"/></g></svg>`;

const MARK_DARK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 128" width="40" height="32" aria-hidden="true"><path fill="#f2f5fa" d="M6 119c13-13 25-29 29-49l-8 6 9-18-9 5c6-14 14-29 27-40C69 9 84 8 97 14l11 6 7 10 18 4 19-1 4 5-4 12-16 6-10-1-8 7-15-1-9-4-10 6-13 24-7 21 7 6-23 6 3-7-17 6 4-8-24 9z"/><path fill="#12161d" d="M96 27l12 5-6 3-6-2 5-1zM127 38l19-1-5 2-13 1zM100 49q12 6 27-2l14-2-12 5q-17 9-29-1z"/><path fill="#12161d" d="M74 22c-8 3-12 12-13 23-1 14-2 21-10 30 9 2 18-3 25-13 8-12 9-25 5-35 2 14-1 24-8 34-5 7-11 11-17 12 6-9 7-16 8-28s4-19 10-23z"/><g stroke="#12161d" stroke-linecap="round" fill="none"><path stroke-width="1.5" d="M90 18q6 1 12 6M85 20q6 0 10 3M59 27q-10 9-14 24M55 36q-7 9-9 18M50 46l-6 13M74 37q2 15-8 28M70 43q0 10-5 17M88 47q-1 7-5 12M31 101l-9 12M39 99l-10 13M46 99l-9 12M53 99l-8 10M60 98l-7 9"/><path stroke-width="4" d="M31 80q16 11 41 12"/><path stroke-width="1.5" d="M33 76q16 11 41 12"/></g><path fill="#e5534b" stroke="#12161d" stroke-width="1.1" d="m68 89 2.3 5.7 6.3.3-5 4 1.6 6.1-5.2-3.5-5.2 3.5 1.6-6.1-5-4 6.3-.3z"/><g transform="rotate(-9 130 54)" stroke-linejoin="round"><path fill="#f2f5fa" stroke="#12161d" stroke-width="2" d="M130 52q9 6 21 7v12q0 20-21 30-21-10-21-30V59q12-1 21-7Z"/><path fill="#e5534b" stroke="#12161d" stroke-width="1.5" d="M130 57q7 4 16.5 6v8q0 16.5-16.5 25-16.5-8.5-16.5-25v-8q9.5-2 16.5-6Z"/><path fill="#12161d" d="M127.5 76.5a5.5 5.5 0 1 1 5 0L135 85h-10Z"/></g></svg>`;

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function renderExecutiveReportHtml({ generatedAt, verdict, attestationSha256, counts, checked, blindSpots }) {
  const badgeColor = counts.HIGH > 0 ? '#c8372d' : (counts.MEDIUM > 0 ? '#d4a843' : '#2f9e6f');
  const verdictLabel = counts.HIGH > 0 ? 'Action Required' : (counts.MEDIUM > 0 ? 'Hardening Recommended' : 'Clean for Checked Scope');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Security Hound — Coverage Report (${esc(attestationSha256)})</title>
<style>
  :root{--paper:#f7f6f2;--white:#fff;--ink:#111419;--muted:#525c6c;--line:rgba(17,20,25,.12);--accent:#c8372d;--serif:"Iowan Old Style",Georgia,serif;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  *{box-sizing:border-box}
  body{margin:0;padding:24px;background:var(--paper);color:var(--ink);font:400 15px/1.5 -apple-system,BlinkMacSystemFont,"Inter",sans-serif}
  .sheet{max-width:780px;margin:0 auto;background:var(--white);border:1px solid var(--line);border-top:3px solid var(--accent);padding:32px}
  .head{display:flex;justify-content:space-between;align-items:center;gap:16px;padding-bottom:16px;border-bottom:1px solid var(--line)}
  .mono{font-family:var(--mono);font-variant-numeric:tabular-nums;font-size:12px;color:var(--muted)}
  h1{font:400 28px/1.1 var(--serif);letter-spacing:-.03em;margin:18px 0 6px}
  h2{font:600 12px/1.4 -apple-system,sans-serif;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:20px 0 8px}
  .pill{display:inline-block;padding:3px 10px;border-radius:999px;font:600 12px var(--mono);color:#fff;background:${badgeColor}}
  .counts{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:16px 0;padding:12px 0;border-block:1px solid var(--line)}
  .counts dt{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
  .counts dd{margin:2px 0 0;font:600 20px var(--mono)}
  ul{margin:0;padding-left:18px} li{margin:4px 0}
  .limits{margin-top:20px;padding:14px 16px;background:var(--paper);border-left:2px solid var(--accent)}
  .foot{margin-top:20px;padding-top:12px;border-top:1px solid var(--line);font-size:12px;color:var(--muted)}
  @page{size:auto;margin:12mm}
  @media print{body{background:#fff;padding:0}.sheet{border:0;border-top:3px solid var(--accent);padding:6mm;max-width:none}}
</style>
</head>
<body>
<article class="sheet">
  <header class="head">
    <div>
      <div class="mono">SECURITY HOUND · OWASP TOP 10 &amp; SOC 2 CC7.1 COVERAGE</div>
      <div class="mono">SHA-256 · ${esc(attestationSha256)} · ${esc(generatedAt)}</div>
    </div>
    ${MARK_LIGHT_SVG}
  </header>
  <h1>Security Coverage Report</h1>
  <p><span class="pill">${esc(verdictLabel)}</span> &nbsp;<span class="mono">${esc(verdict)}</span></p>
  <dl class="counts">
    <div><dt>High</dt><dd>${counts.HIGH}</dd></div>
    <div><dt>Medium</dt><dd>${counts.MEDIUM}</dd></div>
    <div><dt>Low</dt><dd>${counts.LOW}</dd></div>
  </dl>
  <h2>Verified Coverage</h2>
  <ul>${checked.map(c => `<li>${esc(c)}</li>`).join('')}</ul>
  <aside class="limits">
    <h2>Honest Blind Spots (Out of Scope)</h2>
    <ul>${blindSpots.map(b => `<li>${esc(b)}</li>`).join('')}</ul>
  </aside>
  <footer class="foot">Automated local verification by Security Hound. Not a formal penetration test or CPA compliance certification. Zero source code uploaded.</footer>
</article>
</body>
</html>`;
}

export const COVERAGE_CARD_APP_URI = 'ui://securityhound/coverage-card.html';

export const COVERAGE_CARD_APP_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Security Hound Coverage Card</title>
<style>
  :root{--canvas:#0b0d11;--surface:#12161d;--ink:#f2f5fa;--muted:#9aa6b8;--line:rgba(255,255,255,.10);--accent:#e5534b;--clean:#2f9e6f;--warn:#d4a843;--serif:"Iowan Old Style",Georgia,serif;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  @media (prefers-color-scheme:light){:root{--canvas:#f7f6f2;--surface:#fff;--ink:#111419;--muted:#525c6c;--line:rgba(17,20,25,.12);--accent:#c8372d}}
  *{box-sizing:border-box}
  body{margin:0;padding:12px;background:var(--canvas);color:var(--ink);font:400 14px/1.45 -apple-system,BlinkMacSystemFont,"Inter",sans-serif}
  .card{max-width:440px;margin:0 auto;background:var(--surface);border:1px solid var(--line);border-top:2px solid var(--accent);border-radius:10px;padding:16px}
  .top{display:flex;justify-content:space-between;align-items:center;gap:10px}
  .title{font:400 19px/1.15 var(--serif);letter-spacing:-.02em;margin:0}
  .meta{font:500 11px var(--mono);color:var(--muted);margin:6px 0 12px}
  .row{display:flex;justify-content:space-between;align-items:center;padding:7px 0;border-top:1px solid var(--line);font-size:13px}
  .mono{font-family:var(--mono);font-variant-numeric:tabular-nums}
  .b-high{color:var(--accent);font-weight:700}.b-clean{color:var(--clean);font-weight:600}.b-warn{color:var(--warn);font-weight:600}
  details{border-top:1px solid var(--line);padding-top:8px;margin-top:6px;font-size:12px;color:var(--muted)}
  summary{cursor:pointer;color:var(--ink);font-weight:600;min-height:32px;display:flex;align-items:center}
  .btn{margin-top:12px;width:100%;min-height:40px;border:0;border-radius:7px;background:var(--ink);color:var(--canvas);font:600 13px -apple-system,sans-serif;cursor:pointer}
</style>
</head>
<body>
<article class="card">
  <div class="top">
    <h1 class="title" id="verdict">Security Hound Coverage</h1>
    ${MARK_DARK_SVG}
  </div>
  <div class="meta" id="digest">Local-first · Zero code uploaded</div>
  <div id="rows">
    <div class="row"><span>High findings</span><span class="mono" id="c-high">0</span></div>
    <div class="row"><span>Medium findings</span><span class="mono" id="c-med">0</span></div>
    <div class="row"><span>Low findings</span><span class="mono" id="c-low">0</span></div>
  </div>
  <details><summary>Blind spots</summary><p id="blind">Cloud IAM, live database state, and human social engineering are out of scope.</p></details>
  <button class="btn" id="print-btn" type="button">Export Executive PDF</button>
</article>
<script>
  window.addEventListener('message', ev => {
    const d = ev?.data?.params?.structuredContent || ev?.data?.result?.structuredContent;
    if (!d) return;
    if (d.verdict) document.getElementById('verdict').textContent = d.verdict.replace(/_/g, ' ');
    if (d.attestation_sha256) document.getElementById('digest').textContent = 'SHA-256 · ' + d.attestation_sha256 + ' · Zero code uploaded';
    if (d.counts) {
      document.getElementById('c-high').textContent = String(d.counts.HIGH ?? 0);
      document.getElementById('c-med').textContent = String(d.counts.MEDIUM ?? 0);
      document.getElementById('c-low').textContent = String(d.counts.LOW ?? 0);
    }
    if (Array.isArray(d.blind_spots) && d.blind_spots.length) {
      document.getElementById('blind').textContent = d.blind_spots.slice(0, 3).join(' · ');
    }
  });
  document.getElementById('print-btn').addEventListener('click', () => window.print());
</script>
</body>
</html>`;
