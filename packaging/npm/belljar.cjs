#!/usr/bin/env node
// npm, Homebrew and native packages use the same wheel. Never write to the package directory.
'use strict';
const fs = require('node:fs');
const {join} = require('node:path');
const {homedir} = require('node:os');
const {createHash} = require('node:crypto');
const {spawn, spawnSync} = require('node:child_process');

const PYTHON = '3.13.15';
const UV_KNOWS_PYTHON = [0, 12, 3];   // the first uv release that can download it

// Why uv failed, in words a person can act on. An old uv still works where that Python is already installed, so its
// version is only looked at after a failure.
function uvFailure(error, step) {
  if (error?.code === 'ENOENT')
    return 'uv is not installed, or not on PATH. Install it from https://docs.astral.sh/uv/ and start Belljar again';
  const found = /^uv (\d+)\.(\d+)\.(\d+)/.exec(spawnSync('uv', ['--version'], {encoding: 'utf8', timeout: 10000}).stdout ?? '');
  const older = found && UV_KNOWS_PYTHON.map((n, i) => found[i + 1] - n).find(n => n !== 0) < 0;
  if (step === 'venv' && older)
    return `uv ${found.slice(1).join('.')} is too old to install Python ${PYTHON}. Run "uv self update" ` +
      `(or "brew upgrade uv" with Homebrew) to get uv ${UV_KNOWS_PYTHON.join('.')} or newer, and start Belljar again`;
  return (step === 'venv' ? `uv could not prepare Python ${PYTHON} or newer` : 'uv could not install the Belljar packages') +
    '. Check the connection and the message above, and start Belljar again';
}

function prepare() {
  const {wheel, sha256} = require('./wheel.json');
  const file = join(__dirname, wheel);
  if (createHash('sha256').update(fs.readFileSync(file)).digest('hex') !== sha256)
    throw new Error('Bundled wheel checksum mismatch');
  const base = join(homedir(), '.local', 'share', 'belljar-web');
  fs.mkdirSync(base, {recursive: true, mode: 0o700});
  const info = fs.lstatSync(base);
  if (!info.isDirectory() || info.uid !== process.getuid() || (info.mode & 0o077))
    throw new Error('Expected a private directory at ' + base);
  const dest = join(base, 'bootstrap', sha256);
  const ready = join(dest, 'ready');
  const binary = join(dest, 'bin', 'belljar');
  function installed() {
    const marker = fs.lstatSync(ready, {throwIfNoEntry: false});
    if (marker && !marker.isFile()) throw new Error('Invalid ready marker');
    return Boolean(marker);
  }
  if (!installed()) {
    fs.mkdirSync(join(base, 'bootstrap'), {recursive: true, mode: 0o700});
    const lock = dest + '.lock';
    if (process.getuid() === 0) throw new Error('Run Belljar as your regular user');
    fs.mkdirSync(lock, {mode: 0o700});
    try {
      if (installed()) return binary;
      function uv(...args) {
        const p = spawnSync('uv', ['--no-config', ...args], {stdio: ['ignore', 2, 2], timeout: 600000});
        if (p.error || p.status !== 0) throw new Error(uvFailure(p.error, args[0]));
      }
      uv('venv', '--allow-existing', '--python', `>=${PYTHON},<3.14`, dest);
      uv('pip', 'install', '--only-binary', ':all:', '--python', join(dest, 'bin', 'python'), file);
      fs.writeFileSync(ready, '', {flag: 'wx', mode: 0o600});
    } finally {
      fs.rmdirSync(lock);
    }
  }
  return binary;
}

try {
  const child = spawn(prepare(), process.argv.length > 2 ? process.argv.slice(2) : ['serve'], {stdio: 'inherit'});
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => child.kill(signal));
  child.on('exit', code => { process.exitCode = code ?? 1; });
  child.on('error', err => { console.error(err.message); process.exitCode = 1; });
} catch (err) {
  console.error('belljar:', err.message);
  process.exitCode = 1;
}
