// Human-only companion: fresh Chrome context, pipe transport, no automation commands.
// stdout is a PRIVATE pipe to the host. Never run this through an agent-visible shell.
'use strict';
const {createInterface} = require('node:readline');
const {chromium} = require('patchright');

function allowedRequest(url, main, config) {
  let u;
  try { u = new URL(url); } catch { return false; }
  if (u.protocol !== 'https:' || u.username || u.password || (u.port && u.port !== '443')) return false;
  if (config.deny.payment.some(h => u.hostname === h || u.hostname.endsWith('.' + h))) return false;
  return !main || u.hostname === config.site || u.hostname.endsWith('.' + config.site) || u.hostname === 'accounts.google.com';
}
function exportCookies(cookies, url, config) {
  const u = new URL(url);
  if (!allowedRequest(url, true, config) || !(u.hostname === config.site || u.hostname.endsWith('.' + config.site)))
    throw new Error('not_on_site');
  return cookies.filter(c => {
    const host = c.domain.replace(/^\./, '');
    return c.secure === true && !c.partitionKey && (host === config.site || host.endsWith('.' + config.site));
  });
}
async function main() {
  const lines = createInterface({input:process.stdin, crlfDelay:Infinity});
  const it = lines[Symbol.asyncIterator]();
  let browser;
  const timer = setTimeout(() => process.exit(1), 600_000);
  const parentLost = () => { if (browser) browser.close().finally(() => process.exit(1)); else process.exit(1); };
  process.stdin.on('end', parentLost);
  process.once('SIGTERM', parentLost);
  try {
    const {value} = await it.next();
    if (!value || Buffer.byteLength(value) > 16_000) throw new Error('config');
    const config = JSON.parse(value);
    if (!/^[a-z0-9.-]+$/.test(config.site) || !/^http:\/\/127\.0\.0\.1:\d+$/.test(config.proxy) ||
        !allowedRequest(config.url, true, config)) throw new Error('config');
    browser = await chromium.launch({channel:'chrome', headless:false, chromiumSandbox:true,
      proxy:{server:config.proxy, bypass:'<-loopback>'},
      args:['--disable-quic', '--no-pings', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp']});
    const context = await browser.newContext({serviceWorkers:'block', acceptDownloads:false, permissions:[], viewport:null});
    await context.route('**/*', async route => {
      const req = route.request();
      let main = req.isNavigationRequest();
      try { main = main && req.frame().parentFrame() === null; } catch { /* first popup navigation */ }
      if (!allowedRequest(req.url(), main, config)) return route.abort();
      return route.continue();
    });
    context.on('page', p => {
      p.on('download', d => d.cancel().catch(() => {}));
      p.on('filechooser', f => f.setFiles([]).catch(() => {}));
    });
    const page = await context.newPage();
    await page.goto(config.url, {waitUntil:'domcontentloaded', timeout:60_000}).catch(() => {});
    process.stdout.write('{"status":"ready"}\n');
    const command = await it.next();
    if (command.done || command.value !== 'export') return;
    // The original site tab must remain, so a popup returning to another account cannot be exported.
    const cookies = exportCookies(await context.cookies(), page.url(), config);
    const result = JSON.stringify({cookies});
    if (Buffer.byteLength(result) > 100_000) throw new Error('limit');
    process.stdout.write(result + '\n');
  } finally {
    clearTimeout(timer);
    process.stdin.removeListener('end', parentLost);
    if (browser) await browser.close().catch(() => {});
    lines.close();
  }
}
if (require.main === module) main().then(() => process.exit(0), () => process.exit(1));
module.exports = {allowedRequest, exportCookies};
