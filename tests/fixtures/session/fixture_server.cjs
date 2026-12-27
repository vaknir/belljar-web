// The fixture server of the browser scenarios: https://<anything>.test/<file> is answered from the fixture directory through
// context.route (no socket), and every other request is aborted.
const fs = require('node:fs');
const path = require('node:path');
const FIXTURES = process.env.BELLJAR_FIXTURE_DIR || '/t/fixtures/session';

async function newPage(browser, hits) {
  const context = await browser.newContext({serviceWorkers: 'block', acceptDownloads: false, permissions: []});
  await context.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.hostname.endsWith('.test') && url.protocol === 'https:') {
      const file = path.join(FIXTURES, path.basename(url.pathname === '/' ? '/index.html' : url.pathname));
      if (hits) hits.push(`${route.request().method()} ${url.host}${url.pathname}`);
      if (fs.existsSync(file))
        return route.fulfill({status: 200, contentType: 'text/html; charset=utf-8', body: fs.readFileSync(file)});
    }
    return route.abort();
  });
  return context.newPage();
}

module.exports = {newPage};
