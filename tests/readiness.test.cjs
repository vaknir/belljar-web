const test = require('node:test');
const assert = require('node:assert/strict');
const {waitReady, recheck} = require('../sandbox/readiness.cjs');

test('a stalled probe cannot exceed the remaining action budget', {timeout: 1000}, async () => {
  const stats = {};
  await recheck({evaluate: () => new Promise(()=>{})}, stats, () => false, 50);
  assert.equal(stats.content_may_be_incomplete, true);
  assert.equal(stats.content_rechecked, undefined);
});

test('pending API work gets just one additional check', async () => {
  let reads = 0;
  const stats = {};
  await recheck({evaluate: async () => {reads++; return false;}}, stats, () => true);
  assert.equal(reads, 2);
  assert.equal(stats.content_rechecked, true);
  assert.equal(stats.content_may_be_incomplete, true);
});

test('stable controls can finish with background traffic, only after hydration', async () => {
  let tick = 0;
  const start = Date.now();
  const page = {waitForLoadState: () => new Promise(()=>{}),
    evaluate: async () => ({readable:true, busy:tick++ < 2, controls:'ok'})};
  const stats = {};
  await waitReady(page, stats, 2000);
  assert.equal(stats.ready_early, true);
  assert.ok(Date.now() - start >= 600);
  assert.ok(stats.controls_ms > stats.readable_ms);
});

test('never end early on changing, absent, or busy controls', async () => {
  for (const controls of ['', 'spinner', 'changing']) {
    const stats = {};
    let tick = 0;
    await waitReady({waitForLoadState: () => new Promise(()=>{}),
      evaluate: async () => ({readable:true, busy:controls==='spinner',
        controls:controls==='changing' ? String(tick++) : controls})}, stats, 700);
    assert.equal(stats.wait_limit_reached, true);
    assert.ok(!stats.ready_early);
  }
});

test('readiness probe is bounded even if the page becomes unresponsive', async () => {
  const stats = {};
  await waitReady({waitForLoadState: () => new Promise(()=>{}), evaluate: () => new Promise(()=>{})}, stats, 80);
  assert.equal(stats.wait_limit_reached, true);
});

test('idle cannot win while a page reports it is busy', async () => {
  let tick = 0;
  const stats = {};
  await waitReady({waitForLoadState: async () => {}, evaluate: async () =>
    ({readable:true, busy:tick++ < 3, controls:'go'})}, stats, 1500);
  assert.ok(tick >= 4);
  assert.ok(!stats.wait_limit_reached);
});
