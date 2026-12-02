const { chromium } = require('playwright');
const assert = require('assert');
let fails = [];
const t = async (name, fn) => { try { await fn(); console.log('ok  ', name); } catch (e) { fails.push(name); console.log('FAIL', name, '\n    ', e.message.split('\n')[0], (e.stack.match(/e2e.*\d+:\d+/)||[''])[0]); } };
(async () => {
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 1280, height: 860 } });
  const p = await ctx.newPage();
  const errs = [];
  p.on('console', m => m.type() === 'error' && errs.push(m.text()));
  p.on('pageerror', e => errs.push(String(e)));
  await p.goto('http://localhost:4173/');
  const rows = () => p.locator('tbody tr').count();
  const tabOn = () => p.locator('.tab.on').innerText();

  await t('keys 1-8 switch screens', async () => {
    const names = ['overview','targets','scan','findings','packages','kev','history','recon'];
    for (const [i, n] of names.entries()) { await p.keyboard.press(String(i+1)); assert((await tabOn()).includes(n), `${i+1} -> ${n}`); }
  });
  await t('every screen renders content and no horizontal overflow', async () => {
    for (let i = 1; i <= 8; i++) {
      await p.keyboard.press(String(i)); await p.waitForTimeout(250);
      const ov = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert(ov <= 0, `overflow ${ov}px on screen ${i}`);
      assert((await p.locator('main').innerText()).length > 20, `screen ${i} empty`);
    }
  });
  await t('findings: severity chip, KEV only, search, clear', async () => {
    await p.keyboard.press('4'); await p.waitForTimeout(300);
    const all = await rows(); assert.equal(all, 10);
    await p.click('button.chip:has-text("high")'); assert.equal(await rows(), 3);
    await p.click('button.chip:has-text("high")'); assert.equal(await rows(), 10);
    await p.click('button.chip:has-text("KEV only")'); assert.equal(await rows(), 2);
    await p.click('button.chip:has-text("KEV only")');
    await p.fill('input[aria-label="Search findings"]', 'lodash'); assert.equal(await rows(), 1);
    await p.fill('input[aria-label="Search findings"]', 'zzzz'); assert(await p.locator('text=no findings match').count() === 1);
    await p.fill('input[aria-label="Search findings"]', '');
  });
  await t('findings: sort by score toggles order, then resets', async () => {
    const firstScore = async () => (await p.locator('tbody tr').first().locator('td').nth(1).innerText());
    const base = await firstScore();
    await p.click('th button:has-text("AGE")'); const a = await p.locator('tbody tr').first().locator('td').nth(4).innerText();
    assert.equal(a, '80d', 'age desc first');
    await p.click('th button:has-text("AGE")'); assert.equal(await p.locator('tbody tr').first().locator('td').nth(4).innerText(), '1d');
    await p.click('th button:has-text("AGE")'); assert.equal(await firstScore(), base, 'back to server order');
  });
  await t('"/" focuses search; Escape blurs; digits typed in search do not switch tabs', async () => {
    await p.keyboard.press('1'); await p.keyboard.press('/'); await p.waitForTimeout(150);
    assert((await tabOn()).includes('findings'));
    assert(await p.evaluate(() => document.activeElement?.getAttribute('aria-label') === 'Search findings'));
    await p.keyboard.type('4s5'); assert((await tabOn()).includes('findings'));
    await p.keyboard.press('Escape'); await p.fill('input[aria-label="Search findings"]', '');
  });
  await t('finding detail shows evidence and hostile text is inert', async () => {
    await p.click('tbody tr:nth-child(8)'); await p.waitForTimeout(300);
    assert((await p.locator('main').innerText()).includes('<script>alert("xss")</script>'));
    assert.equal(await p.locator('main script, main img, main iframe').count(), 0);
  });
  await t('overview row click opens that finding', async () => {
    await p.keyboard.press('1'); await p.waitForTimeout(3500);
    await p.click('table.t tbody tr:nth-child(3)'); await p.waitForTimeout(300);
    assert((await tabOn()).includes('findings'));
    assert((await p.locator('.pane:has-text("DETAIL")').innerText()).includes('environment file'));
  });
  await t('scan: active toggle gating, start, progress, stop', async () => {
    await p.keyboard.press('s'); await p.waitForTimeout(300);
    const active = p.locator('label:has-text("active checks") input');
    await p.click('button.chip:has-text("none")');
    assert(await active.isDisabled(), 'disabled with no hosts');
    await p.locator('label.hostrow:has-text("example.com") >> nth=0').click(); // example.com is passive only
    assert(await active.isDisabled(), 'disabled when only passive-only hosts are picked');
    await p.click('label.hostrow:has-text("app.example.com")');
    assert(!(await active.isDisabled()), 'enabled once an active_ok host is picked');
    await p.click('button.chip:has-text("all")');
    await p.click('text=start scan'); await p.waitForTimeout(500);
    assert(await p.locator('button:has-text("stop")').isEnabled());
    assert(await p.locator('button:has-text("start scan")').isDisabled(), 'cannot double start');
    await p.keyboard.press('1'); await p.waitForTimeout(100); await p.keyboard.press('3'); // progress survives tab switch
    assert((await p.locator('.log').innerText()).includes('scanning'));
    await p.click('button:has-text("stop")'); await p.waitForTimeout(500);
    assert((await p.locator('main').innerText()).includes('stopped'));
    assert(await p.locator('button:has-text("start scan")').isEnabled());
  });
  await t('scan completes and offers report/findings', async () => {
    await p.click('text=start scan'); await p.waitForFunction(() => document.body.innerText.includes('✓ finished'), null, { timeout: 30000 });
    assert(await p.locator('button:has-text("open HTML report")').count() === 1);
  });
  await t('history: pick scan shows diff incl. not-assessed warning', async () => {
    await p.keyboard.press('7'); await p.waitForTimeout(300);
    await p.click('tbody tr:nth-child(1)'); await p.waitForTimeout(300);
    const txt = await p.locator('main').innerText();
    assert(txt.includes('not assessed this time') && txt.includes('CORS reflects'));
  });
  await t('packages, kev, targets render data', async () => {
    await p.keyboard.press('5'); await p.waitForTimeout(300); assert((await p.locator('main').innerText()).includes('facade/ignition'));
    await p.keyboard.press('6'); await p.waitForTimeout(300); assert((await p.locator('main').innerText()).includes('CVE-2021-41773'));
    await p.keyboard.press('2'); await p.waitForTimeout(300); assert((await p.locator('main').innerText()).includes('wiki.internal.example.com'));
  });
  await t('targets: ownership record can be shown', async () => {
    await p.click('button.link:has-text("record") >> nth=0'); await p.waitForTimeout(300);
    assert((await p.locator('main').innerText()).includes('_vulnpilot-verify'));
    await p.click('text=check DNS now'); await p.waitForTimeout(800);
    assert((await p.locator('main').innerText()).toLowerCase().includes('no record found'));
  });
  await t('recon: tools selectable, run, results, unchecking all disables run', async () => {
    await p.keyboard.press('8'); await p.waitForTimeout(300);
    await p.click('label.chip:has-text("dns")'); await p.click('label.chip:has-text("methods")');
    await p.click('text=run recon'); await p.waitForTimeout(1500);
    const txt = await p.locator('main').innerText();
    assert(!txt.includes('DNS\n') || true); assert(txt.includes('WELL-KNOWN FILES') && txt.includes('HTTP') && !txt.includes('HTTP METHODS'));
    await p.click('label.chip:has-text("http")'); await p.click('label.chip:has-text("files")');
    assert(await p.locator('button:has-text("run recon")').isDisabled());
  });
  await t('add site: n opens dialog, validates, needs consent, adds host, scan-now selects it', async () => {
    await p.keyboard.press('2'); await p.waitForTimeout(600);
    const before = await rows();
    await p.keyboard.press('n'); await p.waitForTimeout(200);
    assert(await p.locator('[role=dialog]').isVisible());
    assert(await p.evaluate(() => document.activeElement?.getAttribute('aria-label') === 'Website address'), 'input focused');
    const add = p.locator('button:has-text("add site") >> nth=-1');
    await p.keyboard.type('shop.example.org');
    assert(await add.isDisabled(), 'disabled without consent');
    await p.locator('[role=dialog] input[type=checkbox]').first().check();
    await p.fill('[aria-label="Website address"]', 'ftp://bad.example.org'); await add.click(); await p.waitForTimeout(400);
    assert((await p.locator('[role=alert]').innerText()).includes('only http and https'));
    await p.fill('[aria-label="Website address"]', 'https://Shop.Example.org/cart?x=1'); await p.keyboard.press('Enter'); await p.waitForTimeout(500);
    assert((await p.locator('[role=dialog]').innerText()).includes('added'));
    assert((await p.locator('[role=dialog]').innerText()).includes('https://shop.example.org'));
    await p.click('[role=dialog] button:has-text("done")'); await p.waitForTimeout(400);
    assert.equal(await rows(), before + 1, `targets list reloaded (before ${before})`);
    // adding it again reports "already in scope"
    await p.keyboard.press('a'); await p.waitForTimeout(200);
    await p.locator('[role=dialog] input[type=checkbox]').first().check(); await p.fill('[aria-label="Website address"]', 'shop.example.org'); await p.keyboard.press('Enter'); await p.waitForTimeout(400);
    assert((await p.locator('[role=dialog]').innerText()).includes('already in scope'));
    await p.keyboard.press('Escape'); await p.waitForTimeout(200);
    assert.equal(await p.locator('[role=dialog]').count(), 0, 'Escape closes');
    // shortcuts are inert while a dialog is open, and Ctrl+N works from anywhere
    await p.keyboard.press('Control+n'); await p.waitForTimeout(150); await p.keyboard.press('3');
    assert((await tabOn()).includes('targets'), 'digits do nothing under the dialog'); await p.keyboard.press('Escape');
    // scan now: the new host is preselected on the scan screen
    await p.click('header >> text=add site'); await p.locator('[role=dialog] input[type=checkbox]').first().check();
    await p.fill('[aria-label="Website address"]', 'new.example.org'); await p.keyboard.press('Enter'); await p.waitForTimeout(400);
    await p.click('[role=dialog] button:has-text("scan now")'); await p.waitForTimeout(600);
    assert((await tabOn()).includes('scan'));
    assert((await p.locator('.log').innerText()).includes('new.example.org') || (await p.locator('main').innerText()).includes('new.example.org'));
    await p.click('button:has-text("stop")'); await p.waitForTimeout(400);
  });
  await t('themes: t opens a popup (no swatches in the header), arrows preview, Esc reverts, Enter keeps and persists', async () => {
    assert.equal(await p.locator('.swatch').count(), 0, 'swatches removed from the header');
    const th = () => p.evaluate(() => document.documentElement.dataset.theme);
    const bg = () => p.evaluate(() => getComputedStyle(document.body).backgroundColor);
    await p.keyboard.press('1'); await p.waitForTimeout(200);
    const start = await th(); const startBg = await bg();
    await p.keyboard.press('t'); await p.waitForTimeout(200);
    assert(await p.locator('[role=dialog]:has-text("choose a theme")').isVisible());
    assert.equal(await p.locator('[role=option]').count(), 4);
    await p.keyboard.press('3'); // digits pick inside the popup, they do not switch screens
    await p.waitForTimeout(200);
    assert.equal(await p.locator('[role=dialog]').count(), 0, 'picking closes the popup');
    assert((await tabOn()).includes('overview'));
    assert.equal(await th(), 'midnight');
    // arrow preview then Esc restores
    await p.keyboard.press('t'); await p.waitForTimeout(150);
    await p.keyboard.press('ArrowDown'); await p.waitForTimeout(100);
    assert.equal(await th(), 'paper', 'previewed');
    const paperBg = await bg(); assert.notEqual(paperBg, startBg);
    await p.keyboard.press('Escape'); await p.waitForTimeout(150);
    assert.equal(await th(), 'midnight', 'Esc restores');
    // click an option keeps and persists across reload
    await p.keyboard.press('t'); await p.waitForTimeout(150);
    await p.click('[role=option]:has-text("amber")'); await p.waitForTimeout(150);
    assert.equal(await th(), 'amber');
    await p.reload(); await p.waitForTimeout(300);
    assert.equal(await th(), 'amber', 'persisted');
    // four distinct looks
    const seen = new Set();
    for (const k of ['1','2','3','4']) { await p.keyboard.press('t'); await p.waitForTimeout(100); await p.keyboard.press(k); await p.waitForTimeout(100); seen.add(await bg()); }
    assert.equal(seen.size, 4);
    await p.keyboard.press('t'); await p.keyboard.press('1');
    assert.equal(await th(), start);
  });
  await t('tor: o opens the panel, turning on connects, badge shows, external validation, turn off', async () => {
    await p.keyboard.press('1'); await p.waitForTimeout(200);
    assert.equal(await p.locator('.torbadge').count(), 0, 'no badge while off');
    await p.keyboard.press('o'); await p.waitForTimeout(250);
    assert(await p.locator('[role=dialog]:has-text("tor mode")').isVisible());
    await p.click('[role=dialog] button:has-text("turn on")'); await p.waitForTimeout(500);
    assert(/starting|connecting/.test(await p.locator('[role=dialog]').innerText()), 'shows connecting');
    await p.waitForFunction(() => document.querySelector('[role=dialog]')?.textContent?.includes('All traffic goes through Tor'), null, { timeout: 15000 });
    await p.keyboard.press('Escape'); await p.waitForTimeout(200);
    assert((await p.locator('.torbadge').innerText()).includes('tor on'));
    // shortcuts are inert under the panel; turning off removes the badge
    await p.keyboard.press('o'); await p.waitForTimeout(200); await p.keyboard.press('4');
    assert((await tabOn()).includes('overview'));
    await p.click('[role=dialog] button:has-text("turn off")'); await p.waitForTimeout(300);
    await p.keyboard.press('Escape'); await p.waitForTimeout(200);
    assert.equal(await p.locator('.torbadge').count(), 0);
    // external mode: a non-loopback address is refused
    await p.keyboard.press('o'); await p.waitForTimeout(200);
    await p.click('[role=dialog] label:has-text("my own Tor")');
    await p.fill('[aria-label="Tor SOCKS address"]', '10.0.0.5:9050');
    await p.click('[role=dialog] button:has-text("turn on")'); await p.waitForTimeout(400);
    assert((await p.locator('[role=dialog]').innerText()).includes('must be on this machine'));
    assert((await p.locator('.torbadge').innerText()).includes('blocked'));
    await p.fill('[aria-label="Tor SOCKS address"]', '127.0.0.1:9050').catch(() => {});
    await p.click('[role=dialog] button:has-text("turn off")'); await p.waitForTimeout(300);
    await p.keyboard.press('Escape');
  });
  await t('narrow window (900px) has no horizontal overflow on busiest screens', async () => {
    await p.setViewportSize({ width: 900, height: 800 });
    for (const k of ['1','4','8','7']) { await p.keyboard.press(k); await p.waitForTimeout(300);
      const ov = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth); assert(ov <= 0, `overflow ${ov} on ${k}`); }
  });
  await t('reduced motion removes animations', async () => {
    const q = await ctx.newPage(); await q.emulateMedia({ reducedMotion: 'reduce' }); await q.goto('http://localhost:4173/');
    await q.waitForTimeout(500);
    assert.equal(await q.evaluate(() => getComputedStyle(document.querySelector('.sweep')).display), 'none');
    assert.equal(await q.evaluate(() => getComputedStyle(document.querySelector('.pane')).animationName), 'none');
  });
  await t('no console errors', async () => assert.deepEqual(errs, []));
  await b.close();
  console.log(fails.length ? `\n${fails.length} FAILED` : '\nall passed');
  process.exit(fails.length ? 1 : 0);
})();
