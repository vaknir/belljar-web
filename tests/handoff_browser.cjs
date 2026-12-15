'use strict';
// Opt-in helper for tests/test_handoff_browser.py: drives the real viewer page in a real Chrome (BELLJAR_TEST_CHROME).
//   node handoff_browser.cjs jpeg <out.jpg>   writes a 400x300 JPEG made by the browser itself
//   node handoff_browser.cjs drive <url>      opens the viewer, clicks, types, tries a scripted click, presses Done
const { chromium } = require('playwright-core');

const launch = () => chromium.launch({ executablePath: process.env.BELLJAR_TEST_CHROME, headless: true });

async function jpeg(out) {
  const browser = await launch();
  const page = await browser.newPage();
  const data = await page.evaluate(() => {
    const c = document.createElement('canvas'); c.width = 400; c.height = 300;
    const x = c.getContext('2d'); x.fillStyle = '#e0f0ff'; x.fillRect(0, 0, 400, 300);
    x.fillStyle = '#c00000'; x.fillRect(100, 100, 60, 40);
    return c.toDataURL('image/jpeg', 0.8).split(',')[1];
  });
  require('node:fs').writeFileSync(out, Buffer.from(data, 'base64'));
  await browser.close();
}

async function drive(url) {
  const out = { console: [], errors: [] };
  const browser = await launch();
  const page = await browser.newPage({ viewport: { width: 900, height: 700 } });
  page.on('console', m => out.console.push(`${m.type()}: ${m.text()}`));
  page.on('pageerror', e => out.errors.push(String(e)));
  await page.goto(url);
  out.decision = await page.textContent('#decision');
  out.doneDisabledAtStart = await page.$eval('#done', e => e.disabled);
  await page.waitForFunction(() => document.getElementById('status').textContent.startsWith('You\u2019re in control'), null, { timeout: 10000 });
  out.canvas = await page.evaluate(() => [document.getElementById('screen').width, document.getElementById('screen').height]);
  out.pixel = await page.evaluate(() => Array.from(document.getElementById('screen').getContext('2d').getImageData(120, 120, 1, 1).data));
  await page.waitForFunction(() => !document.getElementById('done').disabled, null, { timeout: 10000 });
  await page.locator('#screen').scrollIntoViewIfNeeded();
  const box = await page.locator('#screen').boundingBox();
  await page.mouse.click(box.x + 130 * box.width / 400, box.y + 120 * box.height / 300);
  await page.keyboard.type('Ab 7');
  await page.keyboard.press('Enter');
  await page.keyboard.press('Control+a');
  await page.mouse.click(box.x + 10, box.y + 10, { button: 'right' });
  await page.waitForTimeout(300);
  await page.evaluate(() => document.getElementById('done').click());       // a page script, not a user: isTrusted is false
  await page.waitForTimeout(300);
  out.statusAfterScriptedClick = await page.textContent('#status');
  await page.click('#done');
  await page.waitForFunction(() => document.getElementById('status').textContent.startsWith('Done'), null, { timeout: 10000 });
  out.final = await page.textContent('#status');
  console.log(JSON.stringify(out));
  await browser.close();
}

async function mobile(url) {
  const out = { errors: [] };
  const browser = await launch();
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const page = await context.newPage();
  page.on('pageerror', e => out.errors.push(String(e)));
  await page.goto(url);
  await page.waitForFunction(() => !document.getElementById('keyboard').disabled);
  await page.locator('#screen').tap({ position: { x: 100, y: 100 } });
  out.focusAfterTap = await page.evaluate(() => document.activeElement.id);
  out.touchAction = await page.locator('#screen').evaluate(e => getComputedStyle(e).touchAction);
  await page.locator('.manual-tools > summary').tap();
  await page.locator('#keyboard').tap();
  out.focusAfterKeyboard = await page.evaluate(() => document.activeElement.id);
  await page.keyboard.type('test');
  await page.locator('#done').tap();
  await page.waitForFunction(() => document.getElementById('status').textContent.startsWith('Done'));
  out.keyboardDisabledAtEnd = await page.locator('#keyboard').isDisabled();
  console.log(JSON.stringify(out));
  await browser.close();
}

async function credentials(url) {
  const out = { errors: [], console: [] };
  const browser = await launch();
  const page = await browser.newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  page.on('pageerror', e => out.errors.push(String(e)));
  page.on('console', m => out.console.push(`${m.type()}: ${m.text()}`));
  await page.goto(url);
  await page.locator('#private-login').waitFor({state: 'visible'});
  out.layout = await page.evaluate(() => {
    const form = document.getElementById('private-login').getBoundingClientRect();
    const footer = document.querySelector('.session-footer').getBoundingClientRect();
    const fill = document.getElementById('credential-fill').getBoundingClientRect();
    return {formBottom: form.bottom, footerTop: footer.top, fillHeight: fill.height,
      pageWidth: document.documentElement.scrollWidth, viewportWidth: innerWidth};
  });
  out.origin = await page.locator('#credential-origin').textContent();
  await page.locator('#credential-username').fill('synthetic-user');
  await page.locator('#credential-password').fill('synthetic-password');
  await page.locator('#credential-fill').tap();
  await page.locator('#status').filter({hasText:'Details filled.'}).waitFor();
  out.cleared = await page.locator('#credential-password').inputValue() === '' &&
    await page.locator('#credential-username').inputValue() === '';
  out.hidden = await page.locator('#private-login').isHidden();
  await page.locator('#done').tap();
  await page.waitForFunction(() => document.getElementById('status').textContent.startsWith('Done'));
  console.log(JSON.stringify(out));
  await browser.close();
}

// reload: the user reloads the viewer (same browser): the rotated binding cookie from the WebSocket handshake must have been kept,
// so the second page binds again and nothing says "someone else has this link".
async function reload(url) {
  const out = {};
  const browser = await launch();
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(url);
  await page.waitForFunction(() => !document.getElementById('done').disabled, null, { timeout: 10000 });   // bound and armed
  out.cookiesAfterFirstLoad = (await context.cookies()).map(c => `${c.name}:${c.httpOnly}:${c.sameSite}`).sort();
  await page.reload();
  await page.waitForFunction(() => document.getElementById('status').textContent !== 'Connecting...', null, { timeout: 10000 });
  await page.waitForTimeout(2500);
  out.statusAfterReload = await page.textContent('#status');
  out.opensText = await page.textContent('#opens');
  out.opensHidden = await page.$eval('#opens', e => e.hidden);
  out.cookiesAfterReload = (await context.cookies()).map(c => `${c.name}:${c.httpOnly}`).sort();
  console.log(JSON.stringify(out));
  await browser.close();
}

// nocookies: the response's Set-Cookie headers are dropped (a browser or preview that blocks cookies): the viewer must say so and
// must not try to connect.
async function nocookies(url) {
  const out = {};
  const browser = await launch();
  const context = await browser.newContext();
  await context.route('**/h/**', async route => {
    const response = await route.fetch();
    const headers = { ...response.headers() };
    delete headers['set-cookie'];
    await context.clearCookies();          // route.fetch() applies Set-Cookie to the context itself: undo it
    await route.fulfill({ response, headers });
  });
  const page = await context.newPage();
  await page.goto(url);
  await page.waitForTimeout(800);
  out.status = await page.textContent('#status');
  out.sockets = await page.evaluate(() => performance.getEntriesByType('resource').length);
  console.log(JSON.stringify(out));
  await browser.close();
}

const [mode, arg] = process.argv.slice(2);
({ jpeg, reload, nocookies, mobile, credentials }[mode] || drive)(arg).catch(error => { console.log(JSON.stringify({ fatal: String(error) })); process.exit(1); });
