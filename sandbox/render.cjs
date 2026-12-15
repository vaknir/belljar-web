const {chromium} = require('playwright');
(async () => {
  let input = '';
  for await (const chunk of process.stdin) {
    input += chunk;
    if (input.length > 2500000) throw new Error('Input too large');
  }
  const {html, userAgent} = JSON.parse(input);
  if (typeof userAgent !== 'string' || !/^[\x20-\x7e]{1,512}$/.test(userAgent))
    throw new Error('Invalid User-Agent');
  const browser = await chromium.launch({headless:true, chromiumSandbox:true});
  try {
    const context = await browser.newContext({serviceWorkers:'block', acceptDownloads:false,
      permissions:[], javaScriptEnabled:true, userAgent, locale:'en-US'});
    await context.route('**/*', route=>route.abort());
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    await page.setContent(html, {waitUntil:'domcontentloaded', timeout:7000});
    await page.waitForTimeout(350);
    const rendered = await page.content();
    if (rendered.length > 1500000) throw new Error('Output too large');
    process.stdout.write(JSON.stringify({html:rendered}));
  } finally {await browser.close();}
})().catch(error=>{console.error(String(error));process.exitCode=1;});
