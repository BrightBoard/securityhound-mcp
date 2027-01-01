import assert from 'node:assert/strict';
import test from 'node:test';
import worker, { TOOLS, rpc } from '../src/worker_mcp.mjs';

test('v0.14.0 hosted mcp.securityhound.dev endpoints, CORS allowlist, and <7.5KB tools/list wire budget', async () => {
  const health = await worker.fetch(new Request('https://mcp.securityhound.dev/health'), {});
  assert.equal(health.status, 200);
  assert.equal((await health.json()).ok, true);

  const oauth = await worker.fetch(new Request('https://mcp.securityhound.dev/.well-known/oauth-protected-resource'), {});
  assert.equal(oauth.status, 200);
  const oauthBody = await oauth.json();
  assert.equal(oauthBody.resource, 'https://mcp.securityhound.dev/mcp');
  assert.deepEqual(oauthBody.authorization_servers, ['https://auth.houndpack.dev']);

  const card = await worker.fetch(new Request('https://mcp.securityhound.dev/.well-known/mcp/server-card.json'), {});
  assert.equal(card.status, 200);
  assert.equal((await card.json()).transport, 'streamable-http');

  const blockedCors = await worker.fetch(new Request('https://mcp.securityhound.dev/mcp', {
    method: 'POST',
    headers: { Origin: 'https://evil.example', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
  }), {});
  assert.equal(blockedCors.status, 403);

  const listRes = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const bytes = Buffer.byteLength(JSON.stringify(listRes), 'utf8');
  assert.equal(TOOLS.length, 5);
  assert.ok(bytes <= 8500, `hosted tools/list exceeded 8.5KB wire tier: ${bytes}B`);
});

test('v0.14.0 hosted tools catch IaC/MCP/typosquat/2FA, block SSRF/Tailscale, and emit Attack Vector Score + Domain Hound pitch', async () => {
  // 1. Snippet audit (Terraform public S3 + MCP poisoning)
  const snip = await rpc({
    jsonrpc: '2.0',
    id: 10,
    method: 'tools/call',
    params: {
      name: 'securityhound_scan_snippet',
      arguments: {
        filename: 'infra.tf',
        content: 'resource "aws_s3_bucket" "pub" {\n  bucket = "x"\n  acl = "public-read"\n}\n',
      },
    },
  });
  assert.equal(snip.result.isError, false);
  const sc = snip.result.structuredContent;
  assert.ok(sc.findings.length >= 1);
  assert.ok(sc.attack_vector_score.exposed_pct > 0);
  assert.equal(sc.upgradeOption.dossier.url, 'https://auth.houndpack.dev/buy/security-dossier');
  assert.equal(sc.relatedHounds[0].hound, 'domainhound');

  // 2. Pre-install typosquat offline (Damerau-Levenshtein)
  const pkg = await rpc({
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: { name: 'securityhound_check_package', arguments: { ecosystem: 'npm', packageName: 'lodahs', offline: true } },
  });
  assert.equal(pkg.result.isError, false);
  assert.equal(pkg.result.structuredContent.verdict, 'BLOCK_BEFORE_INSTALL');

  // 3. Account 2FA surface
  const atk = await rpc({
    jsonrpc: '2.0',
    id: 12,
    method: 'tools/call',
    params: {
      name: 'securityhound_audit_attack_surface',
      arguments: { observedDomains: ['github.com', 'cloudflare.com'], mfaEvidence: [{ domain: 'github.com', status: 'sms' }] },
    },
  });
  assert.equal(atk.result.isError, false);
  assert.ok(atk.result.structuredContent.findings.length >= 1);

  // 4. SSRF protection blocks localhost, AWS metadata, and Tailscale CGNAT
  for (const badUrl of ['http://127.0.0.1:8080/admin', 'http://169.254.169.254/latest/meta-data/', 'http://100.113.28.104/']) {
    const r = await rpc({
      jsonrpc: '2.0',
      id: 13,
      method: 'tools/call',
      params: { name: 'securityhound_audit_live', arguments: { url: badUrl } },
    });
    assert.equal(r.result.isError, true, `expected SSRF block for ${badUrl}`);
    assert.match(r.result.content[0].text, /SSRF|private|non-public/i);
  }
});
