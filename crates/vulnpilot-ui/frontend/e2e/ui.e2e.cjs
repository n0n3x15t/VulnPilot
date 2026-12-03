// Browser checks for the VulnPilot UI against the mock bridge.
// Run: npm run build && npx vite preview --port 4173 &  then  node e2e/ui.e2e.cjs   (needs Playwright)
const { chromium } = require('playwright');
const assert = require('assert');
const URL = process.env.VP_URL || 'http://localhost:4173/';
const fails = [];
const t = async (name, fn) => {
  try { await fn(); console.log('ok  ', name); }
  catch (e) { fails.push(name); console.log('FAIL', name, '\n    ', e.message.split('\n')[0], (e.stack.match(/e2e.*\d+:\d+/) || [''])[0]); }
};

(async () => {
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 1440, height: 900 } });
  const p = await ctx.newPage();
  const errs = [];
  p.on('console', (m) => m.type() === 'error' && errs.push(m.text()));
  p.on('pageerror', (e) => errs.push(String(e)));
  await p.goto(URL);
  const tab = () => p.locator('.navlink.on').innerText();
  const rows = () => p.locator('main tbody tr').count();
  const main = () => p.locator('main').innerText();
  const overflow = () => p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  const names = ['Overview', 'Targets', 'Scan', 'Findings', 'Packages', 'KEV feed', 'History', 'Recon', 'Traffic', 'Tools'];

  await t('number keys switch screens (0 = the 10th)', async () => {
    for (const [i, n] of names.entries()) { await p.keyboard.press(i === 9 ? '0' : String(i + 1)); assert((await tab()).includes(n), `${i === 9 ? '0' : i + 1} -> ${n}`); }
  });
  await t('every screen renders and has no sideways scroll (1440 and 1000 px)', async () => {
    for (const w of [1440, 1000]) {
      await p.setViewportSize({ width: w, height: 900 });
      for (let i = 1; i <= 9; i++) {
        await p.keyboard.press(String(i)); await p.waitForTimeout(250);
        assert((await main()).length > 40, `screen ${i} empty at ${w}`);
        assert((await overflow()) <= 0, `overflow on screen ${i} at ${w}px`);
      }
    }
    await p.setViewportSize({ width: 1440, height: 900 });
  });
  await t('overview: website row opens that site\'s findings', async () => {
    await p.keyboard.press('1'); await p.waitForTimeout(300);
    await p.click('main tbody tr:has-text("app.example.com")'); await p.waitForTimeout(300);
    assert((await tab()).includes('Findings'));
    assert.equal(await p.locator('main h1').first().innerText(), 'app.example.com');
  });
  await t('findings are per website; "All websites" shows everything', async () => {
    const appRows = await rows();
    assert(appRows > 0);
    for (const tx of await p.locator('main tbody td:nth-child(4)').allInnerTexts()) assert(tx.startsWith('/'), `per-site rows show paths, got ${tx}`);
    await p.click('.item:has-text("All websites")'); await p.waitForTimeout(250);
    assert((await rows()) > appRows, 'all websites shows more');
    await p.click('.item:has-text("staging.example.com")'); await p.waitForTimeout(250);
    assert.equal(await rows(), 1);
    assert((await main()).includes('Apache httpd 2.4.49'));
  });
  await t('findings: severity chip, search, sorting, arrow keys', async () => {
    await p.click('.item:has-text("All websites")'); await p.waitForTimeout(200);
    const total = await rows();
    await p.click('button.chip:has-text("high")'); assert((await rows()) < total);
    await p.click('button.chip:has-text("high")'); assert.equal(await rows(), total);
    await p.fill('[aria-label="Search findings"]', 'lodash'); assert.equal(await rows(), 1);
    await p.fill('[aria-label="Search findings"]', ''); assert.equal(await rows(), total);
    await p.click('th button:has-text("Age")');
    const ages = (await p.locator('main tbody td:last-child').allInnerTexts()).map((x) => parseInt(x, 10));
    assert.deepEqual(ages, [...ages].sort((a, b) => b - a), 'age descending');
    await p.click('th button:has-text("Age")'); await p.click('th button:has-text("Age")');
    const first = await p.locator('main tbody tr.sel').innerText();
    await p.locator('[role=grid]').focus(); await p.keyboard.press('ArrowDown'); await p.waitForTimeout(150);
    assert.notEqual(await p.locator('main tbody tr.sel').innerText(), first, 'arrow key moves the selection');
  });
  await t('findings: detail shows score breakdown; hostile text stays text', async () => {
    await p.click('.item:has-text("blog.example.com")'); await p.waitForTimeout(400);
    const d = await p.locator('[aria-label="Finding detail"]').innerText();
    assert(d.includes('severity ×') && d.includes('exploit'), 'score breakdown');
    assert(d.includes('<script>alert("xss")</script>'));
    assert.equal(await p.locator('main script, main img, main iframe').count(), 0);
  });
  await t('"/" focuses search; digits typed there do not switch screens', async () => {
    await p.keyboard.press('Escape'); await p.keyboard.press('1'); await p.keyboard.press('/'); await p.waitForTimeout(150);
    assert((await tab()).includes('Findings'));
    assert(await p.evaluate(() => document.activeElement?.getAttribute('aria-label') === 'Search findings'));
    await p.keyboard.type('45'); assert((await tab()).includes('Findings'));
    await p.fill('[aria-label="Search findings"]', ''); await p.keyboard.press('Escape');
  });
  await t('scan: active toggle gating, live counters, check matrix, request log, stop', async () => {
    await p.keyboard.press('3'); await p.waitForTimeout(300);
    await p.click('button.chip:has-text("none")');
    const active = p.locator('label.chip:has-text("Active checks") input');
    assert(await active.isDisabled(), 'no sites picked');
    await p.click('label.chip:has-text("example.com") >> nth=0');
    assert(await active.isDisabled(), 'only a passive-only site picked');
    await p.click('label.chip:has-text("app.example.com")');
    assert(!(await active.isDisabled()), 'an active-ok site enables it');
    await p.click('button.chip:has-text("all")');
    await p.click('text=Start scan'); await p.waitForTimeout(1800);
    assert(Number(await p.locator('.stat:has-text("Requests") .v').innerText()) > 0, 'requests counted');
    assert((await p.locator('[role=log]').innerText()).includes('GET'), 'request log lines');
    assert(await p.locator('main tbody td:has-text("✓")').count() > 0, 'matrix cells');
    assert((await p.locator('.navlink.on').innerText()).includes('live'));
    await p.keyboard.press('1'); await p.keyboard.press('3'); // the live view survives switching screens
    assert((await p.locator('[role=log]').innerText()).includes('GET'));
    await p.click('text=Stop scan'); await p.waitForTimeout(400);
    assert((await main()).includes('stopped'));
  });
  await t('scan: completes with a summary and a blocked off-scope redirect counted', async () => {
    await p.click('text=Start scan');
    await p.waitForFunction(() => document.querySelector('main')?.textContent?.includes('View findings'), null, { timeout: 30000 });
    assert(Number(await p.locator('.stat:has-text("Blocked") .v').innerText()) >= 1);
    assert((await p.locator('[role=log]').innerText()).includes('BLOCKED'));
  });
  await t('recon: all tools render; tool toggles; site switch', async () => {
    await p.keyboard.press('8'); await p.waitForTimeout(300);
    await p.click('text=Run recon'); await p.waitForTimeout(1200);
    const txt = await main();
    for (const s of ['DNS', 'Mail security', 'HTTP', 'Cookies', 'TLS certificate', 'Security headers', 'Page map', 'Well-known files', 'Email authentication', 'API surface', 'Subdomain takeover', 'JavaScript']) assert(txt.includes(s), `missing ${s}`);
    assert(txt.includes('grade'));
    for (const tl of ['DNS', 'HTTP', 'TLS', 'Headers', 'Page', 'Files', 'Methods', 'Email', 'API spec', 'Takeover', 'JavaScript']) await p.click(`label.chip:has-text("${tl}")`);
    assert(await p.locator('button:has-text("Run again")').isDisabled(), 'no tool selected');
    await p.click('.item:has-text("app.example.com")'); await p.waitForTimeout(200);
    assert((await p.locator('main h1').innerText()).includes('app.example.com'));
    assert((await main()).includes('Choose the tools'), 'a new site starts empty');
  });
  await t('history: chart bars have height, selecting a run shows what changed', async () => {
    await p.keyboard.press('7'); await p.waitForTimeout(400);
    const hs = await p.$$eval('main section[aria-labelledby=tl] button span span', (els) => els.map((e) => e.getBoundingClientRect().height));
    assert(hs.some((h) => h > 4), 'stacked bars are drawn');
    await p.click('main tbody tr:nth-child(1)'); await p.waitForTimeout(300);
    const d = await p.locator('[aria-label="What changed"]').innerText();
    assert(d.includes('CORS reflects') && d.includes('not assessed'));
    await p.click('button.chip:has-text("audits")'); await p.waitForTimeout(150);
    for (const tx of await p.locator('main tbody td:nth-child(3)').allInnerTexts()) assert.equal(tx, 'audit');
    await p.click('button.chip:has-text("all") >> nth=0');
  });
  await t('kev and packages render and filter', async () => {
    await p.keyboard.press('6'); await p.waitForTimeout(300);
    assert((await main()).includes('Affects you'));
    await p.fill('[aria-label="Filter catalog"]', 'mitel'); await p.waitForTimeout(150);
    assert((await main()).includes('MiCollab'));
    await p.keyboard.press('Escape');
    await p.keyboard.press('5'); await p.waitForTimeout(300);
    const before = await rows();
    await p.click('button.chip:has-text("outdated")'); await p.waitForTimeout(100);
    assert((await rows()) < before);
    await p.click('button.chip:has-text("outdated")');
  });
  await t('add site: validates, needs consent, adds, reports duplicates', async () => {
    await p.keyboard.press('2'); await p.waitForTimeout(400);
    const before = await rows();
    await p.keyboard.press('n'); await p.waitForTimeout(200);
    assert(await p.evaluate(() => document.activeElement?.getAttribute('aria-label') === 'Website address'));
    const add = p.locator('[role=dialog] button:has-text("Add site")');
    await p.keyboard.type('shop.example.org'); assert(await add.isDisabled(), 'consent required');
    await p.locator('[role=dialog] input[type=checkbox]').first().check();
    await p.fill('[aria-label="Website address"]', 'ftp://bad.example.org'); await add.click(); await p.waitForTimeout(300);
    assert((await p.locator('[role=alert]').innerText()).includes('only http and https'));
    await p.fill('[aria-label="Website address"]', 'https://Shop.Example.org/cart?x=1'); await p.keyboard.press('Enter'); await p.waitForTimeout(400);
    assert((await p.locator('[role=dialog]').innerText()).includes('Added'));
    await p.click('[role=dialog] button:has-text("Done")'); await p.waitForTimeout(400);
    assert.equal(await rows(), before + 1);
    await p.keyboard.press('a'); await p.locator('[role=dialog] input[type=checkbox]').first().check();
    await p.fill('[aria-label="Website address"]', 'shop.example.org'); await p.keyboard.press('Enter'); await p.waitForTimeout(300);
    assert((await p.locator('[role=dialog]').innerText()).includes('Already in scope'));
    await p.keyboard.press('Escape'); await p.waitForTimeout(150);
    assert.equal(await p.locator('[role=dialog]').count(), 0);
  });
  await t('theme picker: preview, Esc restores, pick persists, four distinct looks', async () => {
    const th = () => p.evaluate(() => document.documentElement.dataset.theme);
    const bg = () => p.evaluate(() => getComputedStyle(document.body).backgroundColor);
    await p.keyboard.press('t'); await p.waitForTimeout(150);
    assert.equal(await p.locator('[role=option]').count(), 4);
    await p.keyboard.press('ArrowDown'); assert.equal(await th(), 'midnight');
    await p.keyboard.press('Escape'); assert.equal(await th(), 'graphite');
    const seen = new Set();
    for (const k of ['1', '2', '3', '4']) { await p.keyboard.press('t'); await p.waitForTimeout(80); await p.keyboard.press(k); await p.waitForTimeout(80); seen.add(await bg()); }
    assert.equal(seen.size, 4);
    await p.reload(); await p.waitForTimeout(300); assert.equal(await th(), 'paper', 'persisted');
    await p.keyboard.press('t'); await p.keyboard.press('1');
  });
  await t('tor: panel connects, sidebar shows it, external must be loopback, off again', async () => {
    await p.keyboard.press('o'); await p.waitForTimeout(200);
    await p.click('[role=dialog] button:has-text("Turn on")');
    await p.waitForFunction(() => document.querySelector('[role=dialog]')?.textContent?.includes('All traffic goes through Tor'), null, { timeout: 15000 });
    await p.keyboard.press('Escape');
    assert((await p.locator('.side').innerText()).includes('Tor connected'));
    await p.keyboard.press('o'); await p.click('[role=dialog] button:has-text("Turn off")'); await p.waitForTimeout(200);
    await p.click('[role=dialog] label:has-text("My own Tor")');
    await p.fill('[aria-label="Tor SOCKS address"]', '10.0.0.5:9050');
    await p.click('[role=dialog] button:has-text("Turn on")'); await p.waitForTimeout(300);
    assert((await p.locator('[role=dialog]').innerText()).includes('must be on this machine'));
    assert((await p.locator('.side').innerText()).includes('blocked'));
    await p.click('[role=dialog] button:has-text("Turn off")'); await p.keyboard.press('Escape');
  });
  await t('command palette: ⌘K, type, Enter runs it', async () => {
    await p.keyboard.press('Control+k'); await p.waitForTimeout(200);
    await p.keyboard.type('recon · app'); await p.keyboard.press('Enter'); await p.waitForTimeout(300);
    assert((await tab()).includes('Recon'));
    assert((await p.locator('main h1').innerText()).includes('app.example.com'));
  });
  await t('shortcuts: inert under a dialog, alive after clicking a checkbox', async () => {
    await p.keyboard.press('n'); await p.waitForTimeout(150); await p.keyboard.press('3');
    assert((await tab()).includes('Recon'), 'digits do nothing under a dialog');
    await p.keyboard.press('Escape');
    await p.keyboard.press('3'); await p.click('label.chip:has-text("Nuclei") input'); await p.keyboard.press('1');
    assert((await tab()).includes('Overview'), 'a focused checkbox does not swallow shortcuts');
  });
  await t('traffic: setup flow, live capture, filters, redacted detail, GET-only replay, remove', async () => {
    await p.keyboard.press('9'); await p.waitForTimeout(300);
    let txt = await main();
    assert(txt.includes('Four steps') && txt.includes('Create a private certificate'));
    assert(await p.locator('button:has-text("Start capturing")').isDisabled(), 'cannot start without a certificate');
    await p.click('button:has-text("Create certificate")'); await p.waitForTimeout(400);
    assert((await main()).includes('limited to:'), 'name constraints shown');
    await p.click('button:has-text("Trust certificate")'); await p.waitForTimeout(600);
    assert((await main()).includes('trusted'));
    await p.click('button:has-text("Start capturing")'); await p.waitForTimeout(2600);
    txt = await main();
    assert(txt.includes('capturing · proxy 127.0.0.1:9091'), 'live view');
    assert((await rows()) >= 4, 'requests stream in');
    assert(Number(await p.locator('.stat:has-text("Passed through") .v').innerText()) > 0);
    await p.click('button.chip:has-text("with issues")'); await p.waitForTimeout(200);
    for (const tx of await p.locator('main tbody td:last-child').allInnerTexts()) assert(tx.trim().length > 0, 'only rows with issues');
    await p.click('button.chip:has-text("everything")');
    await p.click('main tbody tr:has-text("/api/reports/export")'); await p.waitForTimeout(300);
    const d = await p.locator('[aria-label="Request detail"]').innerText();
    assert(d.includes('[redacted]') && d.includes('PG::ConnectionBad'), 'response body shown, secrets redacted');
    assert(!(await p.locator('button:has-text("Replay")').isDisabled()), 'GET can be replayed');
    await p.click('main tbody tr:has-text("/api/projects/17")'); await p.waitForTimeout(300);
    assert(await p.locator('button:has-text("Replay")').isDisabled(), 'PUT cannot be replayed');
    assert.equal(await p.locator('main script').count(), 0, 'captured HTML is shown as text');
    await p.click('button:has-text("Stop & save")'); await p.waitForTimeout(400);
    assert((await p.locator('.toast').innerText()).includes('saved to Findings'));
    await p.click('button:has-text("Setup")'); await p.waitForTimeout(200);
    await p.click('button:has-text("Remove everything")'); await p.click('button:has-text("Yes, remove")'); await p.waitForTimeout(400);
    assert((await main()).includes('Create certificate'), 'back to a clean setup');
  });
  await t('tools: install state and active-gating shown, passive tool runs', async () => {
    await p.keyboard.press('0'); await p.waitForTimeout(200); // Tools screen
    const txt = await main();
    assert(txt.includes('subfinder') && txt.includes('sqlmap'), 'tools listed');
    assert(txt.includes('not installed'), 'missing tools marked');
    assert(txt.includes('runs inside the scan'), 'nuclei shown as integrated');
    // example.com is passive-only by default: active tools are gated
    assert(txt.includes('host not opted in') || txt.includes('needs active mode'), 'active tools gated off');
    // run a passive tool
    await p.locator('[data-tool="subfinder"] button:has-text("Run")').click();
    await p.waitForTimeout(1100);
    assert((await main()).includes('subdomain'), 'passive tool produced facts');
  });
  await t('tools: recon deep tools surface findings', async () => {
    await p.keyboard.press('8'); await p.waitForTimeout(200); // Recon
    await p.click('button:has-text("Run recon")'); await p.waitForTimeout(1200);
    const txt = await main();
    assert(txt.includes('Issues found'), 'recon findings banner');
    assert(txt.includes('Email authentication') && txt.includes('Subdomain takeover'), 'deep sections render');
    assert(txt.includes('[redacted]') || txt.includes('redacted'), 'js secret is redacted');
  });
  await t('reduced motion is respected', async () => {
    const q = await ctx.newPage(); await q.emulateMedia({ reducedMotion: 'reduce' }); await q.goto(URL); await q.waitForTimeout(300);
    assert.equal(await q.evaluate(() => getComputedStyle(document.querySelector('.bar > span') ?? document.body).transitionDuration), '0s');
    await q.close();
  });
  await t('no console errors', async () => assert.deepEqual(errs, []));
  await b.close();
  console.log(fails.length ? `\n${fails.length} FAILED` : '\nall passed');
  process.exit(fails.length ? 1 : 0);
})();
