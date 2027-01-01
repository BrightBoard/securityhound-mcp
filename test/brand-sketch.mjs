// Run with Playwright Core and its Chromium and WebKit browsers installed.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { extname } from 'node:path';

const { chromium, webkit } = createRequire(import.meta.url)('playwright-core');
const root = new URL('../brand-sketch/', import.meta.url);
const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.jpg': 'image/jpeg', '.txt': 'text/plain' };
const server = createServer(async (req, res) => {
  try {
    const file = new URL(req.url.slice(1), root);
    if (!file.href.startsWith(root.href)) throw Error();
    const data = await readFile(file);
    res.writeHead(200, { 'Content-Type': types[extname(file.pathname)] }).end(data);
  } catch {
    res.writeHead(404).end();
  }
});
const pages = ['index', 'benchmarks', 'trust', 'about', 'privacy', 'terms'];
const commands = {
  Claude: 'claude mcp add securityhound -- npx -y github:BrightBoard/securityhound-mcp',
  ChatGPT: 'npx -y github:BrightBoard/securityhound-mcp',
  Codex: 'codex mcp add securityhound -- npx -y github:BrightBoard/securityhound-mcp',
};
const policy = "default-src 'none'; img-src 'self' data: file:; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'none'";

async function check(browser, base) {
  const page = await browser.newPage({ reducedMotion: 'reduce' });
  const errors = [];
  page.setDefaultTimeout(3500);
  page.on('pageerror', error => errors.push(error.message));
  page.on('response', response => { if (!response.ok()) errors.push(response.url()); });
  page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
  await page.route('**/*', route => {
    const url = route.request().url();
    if (url.startsWith(base.href)) return route.continue();
    errors.push(url);
    return route.abort();
  });
  await page.addInitScript(() => {
    window.print = () => { window.printed = true; };
    Object.defineProperty(navigator, 'clipboard', { value: {
      writeText: async value => { window.copied = value; },
    } });
    window.shift = 0;
    if (PerformanceObserver.supportedEntryTypes.includes('layout-shift')) {
      new PerformanceObserver(list => {
        for (const entry of list.getEntries()) if (!entry.hadRecentInput) window.shift += entry.value;
      }).observe({ type: 'layout-shift', buffered: true });
    }
  });
  for (const width of [320, 390, 1440]) {
    await page.setViewportSize({ width, height: width === 320 ? 568 : 900 });
    for (const name of pages) {
      const url = new URL(name + '.html', base);
      await page.goto(url.href);
      assert.equal(await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content'), policy);
      assert.deepEqual(await page.locator('.mast a').evaluateAll(links => links.map(a => a.href)),
        pages.slice(0, 4).map(id => new URL(id + '.html', base).href));
      assert.deepEqual(await page.locator('footer a').evaluateAll(links => links.map(a => a.href).sort()),
        [...pages.slice(1).map(id => new URL(id + '.html', base).href), 'mailto:security@securityhound.dev'].sort());
      assert.equal(await page.locator('h1').count(), 1);
      assert.deepEqual(await page.evaluate(async () => {
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        const defects = [];
        if (document.documentElement.scrollWidth > innerWidth) defects.push('overflow');
        if (window.shift) defects.push('CLS ' + window.shift);
        if ([...document.images].some(img => !img.naturalWidth)) defects.push('image');
        const top = document.querySelector('.mast .brand').offsetTop;
        for (const a of document.querySelectorAll('.mast a, footer a')) {
          if (a.closest('.mast') && a.offsetTop !== top) defects.push('header wrap');
          if (a.offsetHeight < 44 || a.offsetWidth < 44) defects.push(a.outerHTML.slice(0, 65));
        }
        return defects;
      }), [], url.href + ' at ' + width);
      if (name === 'benchmarks') {
        const ids = await page.locator('tbody tr').evaluateAll(rows => rows.map(r => r.dataset.bench));
        assert.equal(new Set(ids.filter(Boolean)).size, 9);
      }
      if (name !== 'index') continue;
      for (const area of ['.hero', '.closing']) {
        for (const [platform, command] of Object.entries(commands)) {
          await page.locator(area + ' .apps').getByRole('button', { name: platform }).click();
          const dialog = page.locator('#connect[open]');
          assert.equal(await dialog.getByRole('tab', { selected: true }).innerText(), platform);
          assert.equal(await dialog.evaluate(d => d.scrollWidth <= d.clientWidth), true);
          assert.equal(await dialog.locator('.local a').getAttribute('href'), 'https://github.com/BrightBoard/securityhound-mcp');
          assert.equal(await dialog.locator('.assurance a').first().getAttribute('href'), './trust.html');
          await dialog.getByText('Copy command', { exact: true }).click();
          await dialog.getByText('Copied', { exact: true }).waitFor();
          assert.equal(await page.evaluate(() => window.copied), command);
          await dialog.getByText('See sample chat').click();
          assert.equal(await page.locator('#patcher').innerText(), platform);
          assert.equal(await dialog.count(), 0);
        }
      }
      await page.locator('.switcher button').first().click();
      assert.equal(await page.locator('#patcher').innerText(), 'Claude');
      await page.locator('.hero .apps button').first().click();
      await page.keyboard.press('ArrowRight');
      assert.equal(await page.getByRole('tab', { selected: true }).innerText(), 'ChatGPT');
      await page.getByRole('tab', { name: 'Terminal / CI' }).click();
      assert.equal(await page.locator('#command').textContent(), 'npx -y github:BrightBoard/securityhound-mcp scan . --fail-on high');
      await page.getByRole('tab', { name: 'Codex' }).click();
      await page.evaluate(() => {
        navigator.clipboard.writeText = async () => { throw Error('denied'); };
        // Exercise the browser's real fallback without overwriting the user's clipboard.
        document.addEventListener('copy', event => {
          event.preventDefault();
          const field = document.activeElement;
          window.fallback = field.value.slice(field.selectionStart, field.selectionEnd);
        }, { once: true });
      });
      await page.getByText('Copy command', { exact: true }).click();
      await page.getByText('Copied', { exact: true }).waitFor();
      assert.equal(await page.evaluate(() => window.fallback), commands.Codex);
      assert.equal(await page.locator('textarea').count(), 0);
      await page.evaluate(() => { document.execCommand = () => false; });
      await page.locator('#copy').click();
      await page.getByText('Copy manually', { exact: true }).waitFor();
      assert.equal(await page.evaluate(() => window.getSelection().toString()), commands.Codex);
      await page.keyboard.press('Escape');
      for (const trigger of ['.proof .outline', '.mini']) {
        await page.locator(trigger).click();
        await page.locator('#print').click();
        assert.equal(await page.evaluate(() => window.printed), true);
        await page.locator('#report').getByText('Close').click();
      }
    }
    assert.deepEqual(errors, []);
    console.log(browser.browserType().name(), base.protocol, width, 'passed');
  }
  await page.close();
}

try {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  for (const engine of [chromium, webkit]) {
    const browser = await engine.launch();
    try {
      await check(browser, root);
      await check(browser, new URL('http://127.0.0.1:' + server.address().port + '/'));
    } finally {
      await browser.close();
    }
  }
} finally {
  server.close();
}
