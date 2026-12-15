const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {EventEmitter} = require('node:events');
const path = require('node:path');

test('one backpressured browser socket does not stall another tunnel', () => {
  const input = new EventEmitter();
  input.paused = false;
  input.pause = () => {input.paused = true;};
  input.resume = () => {input.paused = false;};
  input.feed = message => {
    if (!input.paused) input.emit('line', JSON.stringify(message));
  };
  const proxy = new EventEmitter();
  const stdout = new EventEmitter();
  stdout.write = () => true;
  const context = {
    require: name => {
      if (name === 'node:http') return {createServer: () => proxy};
      if (name === 'node:readline') return {createInterface: () => input};
      if (name === './snapshot.cjs') return {snapshotPage: () => ''};
      if (name === 'patchright') return {chromium: {}};
      return require(name);
    },
    process: {stdin: {}, stdout, exit: () => assert.fail('unexpected process exit')},
    Buffer, URL, setInterval, clearInterval, setTimeout, clearTimeout,
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../sandbox/online.cjs'), 'utf8'), context);
  function socket(blocked) {
    const value = new EventEmitter();
    value.received = [];
    value.pause = value.resume = value.destroy = () => {};
    value.write = data => {value.received.push(Buffer.from(data).toString()); return !blocked;};
    return value;
  }
  const slow = socket(true);
  const healthy = socket(false);
  proxy.emit('connect', {url:'example.com:443'}, slow, Buffer.alloc(0));
  proxy.emit('connect', {url:'example.org:443'}, healthy, Buffer.alloc(0));
  input.feed({op:'data', id:1, data:Buffer.from('slow data').toString('base64')});
  input.feed({op:'data', id:2, data:Buffer.from('healthy data').toString('base64')});
  assert.deepEqual(healthy.received, ['healthy data']);
});
