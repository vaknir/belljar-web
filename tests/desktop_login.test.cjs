const test = require('node:test');
const assert = require('node:assert/strict');
const {allowedRequest, exportCookies} = require('../scripts/desktop-login.cjs');
const config = {site:'booking.com', deny:{payment:['stripe.com'], sso:[], consent:[]}};
test('native login navigation stays on the chosen site or the Google login host', () => {
  for (const url of ['https://booking.com/', 'https://account.booking.com/', 'https://accounts.google.com/'])
    assert.equal(allowedRequest(url, true, config), true, url);
  for (const url of ['file:///etc/passwd','http://booking.com/','https://booking.com.evil.com/',
    'https://u:p@booking.com/','https://mail.google.com/','https://stripe.com/', 'https://booking.com:8443/'])
    assert.equal(allowedRequest(url, true, config), false, url);
  assert.equal(allowedRequest('https://www.gstatic.com/script.js', false, config), true);
});
test('native export excludes Google and rejects off-site completion', () => {
  const cookies = [{domain:'.booking.com',secure:true,value:'SITE'}, {domain:'.google.com',value:'IDP'},
    {domain:'.evilbooking.com',value:'EVIL'}];
  assert.deepEqual(exportCookies(cookies, 'https://booking.com/account', config), [cookies[0]]);
  assert.throws(() => exportCookies(cookies, 'https://accounts.google.com/', config));
});

test('native export drops insecure and partitioned cookies instead of failing a real site connection', () => {
  const cookies = [{domain:'.booking.com',secure:true,value:'AUTH'},
    {domain:'.booking.com',secure:false,value:'ANALYTICS'},
    {domain:'.booking.com',secure:true,value:'PARTITIONED',partitionKey:'https://elsewhere.com'}];
  assert.deepEqual(exportCookies(cookies, 'https://booking.com/', config), [cookies[0]]);
});
