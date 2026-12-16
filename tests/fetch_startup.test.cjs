const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {EventEmitter} = require('node:events');

test('fetch loads the driver during display startup and waits before launching', async () => {
  const events = [];
  const input = new EventEmitter();
  let poll;
  const context = {
    require(name) {
      if (name === 'node:readline') return {createInterface: () => input};
      if (name === 'node:child_process') return {spawn() { events.push('display'); return new EventEmitter(); }};
      if (name === 'node:fs') return {existsSync: () => true};
      if (name === 'patchright') { events.push('driver'); return {chromium: {}}; }
      if (name === './snapshot.cjs') return {};
      if (name === 'node:http') return {createServer: () => ({on() {}, listen() { events.push('listen'); }})};
      return require(name);
    },
    process: {env:{}, once() {}, stdin:input},
    setInterval(fn) { poll = fn; }, clearInterval() {}, setTimeout() {}, clearTimeout() {}
  };
  vm.runInNewContext(fs.readFileSync(require.resolve('../sandbox/online.cjs'), 'utf8'), context);
  input.emit('line', JSON.stringify({op:'start', url:'https://example.org/'}));
  assert.deepEqual(events, ['display', 'driver']);
  poll();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(events.includes('listen'));
});
