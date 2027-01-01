const {test} = require('./virtual_clock.cjs');
const assert = require('node:assert/strict');
const {waitReady, recheck} = require('../sandbox/readiness.cjs');

test('a stalled probe cannot exceed the remaining action budget', async () => {
  const stats = {};
  const start = Date.now();
  await recheck({evaluate: () => new Promise(()=>{})}, stats, () => false, 50);
  assert.ok(Date.now() - start <= 60);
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

test('stable visible content with lingering requests is provisional and bounded', async () => {
  const stats = {};
  await waitReady({waitForLoadState:()=>new Promise(()=>{}),
    evaluate:async()=>({readable:true,busy:false,controls:'stable'})},stats,2300,()=>true);
  assert.equal(stats.ready_early,true);
  assert.equal(stats.content_may_be_incomplete,true);
});

test('only a guarded anonymous non-submit click can use the early quiet path', () => {
  const {canSettleEarly} = require('../sandbox/session_act.cjs');
  const s = {params:{adaptive_ready:true},commit:{postOnly:true,backgroundOk:true}};
  assert.equal(canSettleEarly(s,'click'),true);
  for (const change of [{commit:null},{commit:{postOnly:false,backgroundOk:true}},
    {hadHandoff:true},{params:{adaptive_ready:true,connectionCookies:[{}]}},{commit:{postOnly:true,backgroundOk:true,consent:true}}])
    assert.equal(canSettleEarly({...s,...change},'click'),false);
  for (const kind of ['type','press','type_secret','select']) assert.equal(canSettleEarly(s,kind),false);
});

// Changing controls under a busy indicator, held still by stable rows or by distinct stable labels.
for (const [title, stable, budget] of [
  ['stable result controls can be read provisionally during progress, never treated as complete', {rows:'two stable articles'}, 2400],
  ['distinct stable result labels allow provisional reading with a busy background', {labels:'version A, version B, version C'}, 2200]]) {
  test(title, async () => {
    const stats = {};
    await waitReady({waitForLoadState:async()=>{}, evaluate:async()=>({
      readable:true,busy:true,controls:'changing'+Date.now(),...stable
    })},stats,budget,()=>true);
    assert.equal(stats.ready_early,true);
    assert.equal(stats.content_may_be_incomplete,true);
  });
}

test('changing content cannot win over a busy indicator', async () => {
  let i = 0;
  const stats = {};
  await waitReady({waitForLoadState:async()=>{},evaluate:async()=>({
    readable:true,busy:true,controls:'unchanged',rows:String(++i)
  })},stats,1900);
  assert.equal(stats.wait_limit_reached,true);
  assert.equal(stats.ready_early,false);
});

test('a probe that outlives the budget reports the limit even when the network is idle', async () => {
  const stats = {};
  await waitReady({waitForLoadState:async()=>{},evaluate:()=>new Promise(()=>{})},stats,50);
  assert.equal(stats.wait_limit_reached,true);
  assert.equal(stats.ready_early,false);
});

test('distinct stable result labels allow provisional reading with a busy background', async () => {
  const stats = {};
  await waitReady({waitForLoadState:async()=>{},evaluate:async()=>({
    readable:true,busy:true,controls:'changing'+Date.now(),labels:'version A, version B, version C'
  })},stats,2200,()=>true);
  assert.equal(stats.ready_early,true);
  assert.equal(stats.content_may_be_incomplete,true);
});

test('a navigation during click readiness uses the starting commit counter', async () => {
  const {settle} = require('../sandbox/session_act.cjs');
  const readiness = require('../sandbox/readiness.cjs');
  const original = readiness.waitReady;
  const s = {navSeq:8, navCommits:3, network:{}, netInflight:new Set([1]),
    params:{adaptive_ready:true}, commit:{postOnly:true,backgroundOk:true},
    actionDeadline:Date.now()+4500};
  let captured = false;
  const page = {evaluate:async()=>2000, waitForLoadState:async state=>{captured = state === 'domcontentloaded';},
    waitForFunction:async()=>{}};
  try {
    readiness.waitReady = async (_page, stats, _budget, pending) => {
      if (stats === s.network) return;
      assert.equal(pending(),true);
      s.navSeq++;
      s.navCommits++;
      s.navEndedAt=Date.now()-600;
    };
    await settle(page,s,{type:'click'},8,3);
    assert.equal(captured,true);
  } finally {
    readiness.waitReady = original;
  }
});

test('quiet DOM does not complete an early click with an outstanding data request', async () => {
  const {settle} = require('../sandbox/session_act.cjs');
  const s = {navSeq:1, navCommits:1, network:{}, netInflight:new Set([1]),
    params:{adaptive_ready:true}, commit:{postOnly:true,backgroundOk:true},
    actionDeadline:Date.now()+5000};
  const page = {evaluate:async (_f,arg)=> arg ? 2000 : {readable:true,controls:'stable'},
    waitForLoadState:()=>new Promise(()=>{})};
  const timer = setTimeout(()=>{s.netInflight.clear();s.lastNetAt=Date.now();},2500);
  try {
    await settle(page,s,{type:'click'},1,1);
    assert.equal(s.netInflight.size,0);
  } finally {
    clearTimeout(timer);
  }
});

test('a populated counter layout can settle with live background requests', async () => {
  const network = {};
  await waitReady({waitForLoadState: () => new Promise(() => {}),
    evaluate: async () => ({readable: true, busy: false, controls: String(Date.now()), counters: 'Count #\nTotal #\nNew #'})},
    network, 1300, () => true);
  assert.equal(network.ready_early, true);
  assert.equal(network.content_may_be_incomplete, true);
  assert.ok(network.readiness_ms >= 350);
  assert.equal(network.counters, undefined);
});

test('busy, changing or unreadable counters cannot settle early', async () => {
  for (const state of [{readable: false}, {busy: true}, {changing: true}]) {
    const network = {};
    let i = 0;
    await waitReady({waitForLoadState: () => new Promise(() => {}),
      evaluate: async () => ({readable: true, ...state, counters: state.changing ? String(++i) : 'count #'})},
      network, 550);
    assert.equal(network.wait_limit_reached, true);
    assert.ok(!network.ready_early);
  }
});

test('settled polling counters keep provisional status after a short recheck', async () => {
  const stats = {};
  let probes = 0;
  const settled = await waitReady({waitForLoadState: () => new Promise(()=>{}),
    evaluate: async () => ({readable:true, busy:false, counters:'one # two # three #'})},
    stats, 1200, () => true);
  assert.equal(settled, true);
  await recheck({evaluate: async () => {probes++; return false;}}, stats, () => true, 500, settled);
  assert.equal(probes, 2);
  assert.equal(stats.content_may_be_incomplete, true);
});

test('a new loader cancels the shorter counter retry', async () => {
  const stats = {};
  let probes = 0;
  await recheck({evaluate: async () => {probes++; return true;}}, stats, () => true, 400, true);
  assert.equal(probes, 1);
  assert.equal(stats.content_may_be_incomplete, true);
});
