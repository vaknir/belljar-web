// Exercise the built archive offline. A lockfile binds npm ci to its exact bytes.
const fs = require('node:fs');
const {createHash} = require('node:crypto');
const [archive, target] = process.argv.slice(2);
const {name, version, bin} = require('../packaging/npm/package.json');
const integrity = 'sha512-' + createHash('sha512').update(fs.readFileSync(archive)).digest('base64');
const resolved = 'file:package.tgz';
const dependencies = {[name]: resolved};
fs.mkdirSync(target);
fs.copyFileSync(archive, target + '/package.tgz');
fs.writeFileSync(target + '/package.json', JSON.stringify({name: 'belljar-smoke', private: true, dependencies}));
fs.writeFileSync(target + '/package-lock.json', JSON.stringify({
  name: 'belljar-smoke', lockfileVersion: 3, requires: true,
  packages: {'': {name: 'belljar-smoke', dependencies}, ['node_modules/' + name]: {version, resolved, integrity, bin}}
}));
