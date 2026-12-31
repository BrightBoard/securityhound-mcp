import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { TOOLS, SERVER_INSTRUCTIONS, SERVER_INFO } from '../src/server.mjs';
import { COVERAGE_CARD_APP_HTML } from '../src/ui.mjs';

const FORBIDDEN_PRIVATE_CANARIES = [
  'larshvinden',
  'jonas.md',
  'skena-eats-the-world',
  'cumming',
  'dunwoody',
  'tustin',
  'alfredbot',
  'mac studio',
  'private_audio',
  'writer-private',
  'native-prod',
  'skena-prod',
  'rainmaker',
];

test('v0.7.3 Pre-Release Zero-Leakage Canary Gate (Lesson #38): 0 private tokens in MCP metadata, UI card, and public website', () => {
  const mcpBlob = JSON.stringify({ SERVER_INFO, SERVER_INSTRUCTIONS, TOOLS, COVERAGE_CARD_APP_HTML }).toLowerCase();
  for (const canary of FORBIDDEN_PRIVATE_CANARIES) {
    assert.equal(mcpBlob.includes(canary), false, `LEAKED PRIVATE CANARY in MCP metadata/UI: ${canary}`);
  }

  const siteDir = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../brand-sketch');
  for (const file of fs.readdirSync(siteDir).filter((f) => f.endsWith('.html'))) {
    const html = fs.readFileSync(path.join(siteDir, file), 'utf8').toLowerCase();
    for (const canary of FORBIDDEN_PRIVATE_CANARIES) {
      assert.equal(html.includes(canary), false, `LEAKED PRIVATE CANARY in ${file}: ${canary}`);
    }
  }
});
