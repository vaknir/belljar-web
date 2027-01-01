// node:test's `test`, with setTimeout and Date on a clock that jumps to the next millisecond as soon as nothing is left
// to run. The code under test is unchanged and still waits its real 40 ms, 500 ms or 5 s; the test just does not sit
// through them. Elapsed-time assertions hold exactly, whatever the load of the machine.
// Only for tests whose page is a fake object. One that waits for a real process, socket or file needs the real clock.
// A test's {timeout} option still counts real time: assert on Date.now() to bound a wait.
const nodeTest = require('node:test');

const LIMIT_MS = 120_000;   // of virtual time: a wait that never ends fails here instead of hanging the suite
const turn = setImmediate;  // the real one: a turn of the event loop lets every ready promise callback run first

async function run(fn, t) {
  t.mock.timers.enable({apis: ['setTimeout', 'Date'], now: Date.now()});
  let settled = false;
  const outcome = Promise.resolve(fn(t)).finally(() => { settled = true; });
  outcome.catch(() => {});  // awaited below; this only keeps an early failure from counting as unhandled
  for (let elapsed = 0; elapsed <= LIMIT_MS; elapsed++) {
    await new Promise(resolve => turn(resolve));
    if (settled) return outcome;
    t.mock.timers.tick(1);
  }
  throw new Error(`still waiting after ${LIMIT_MS} ms of virtual time`);
}

function test(name, options, fn = options) {
  return nodeTest(name, fn === options ? {} : options, t => run(fn, t));
}

module.exports = {test};
