// Parse data with Acorn. Never eval, import or execute fetched script content.
import {parse} from 'acorn';
import retire from 'retire/lib/retire.js';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const batchMode = process.argv[2] === '--batch';
// A byte in a JSON string can take six characters when escaped. Bound decoded scripts separately.
const maxInput = batchMode ? 6 * 1_500_000 + 128 : 500_000;
process.stdin.setEncoding('utf8');
let input = '';
for await (const chunk of process.stdin) {
  input += chunk;
  if (input.length > maxInput) process.exit(2);
}

let feedOK = false;
let repo = null;
try {
  const feed = JSON.parse(readFileSync(new URL('../state/retire-feed.json', import.meta.url), 'utf8'));
  const age = Date.now() - Date.parse(feed.fetched_at);
  feedOK = age >= 0 && age < 7*24*3600*1000;
  repo = JSON.parse(retire.replaceVersion(JSON.stringify(feed.repository)));
} catch { feedOK = false; }

function analyzeOne(source) {
  if (typeof source !== 'string' || Buffer.byteLength(source) > 500_000) {
    return {complete:false, reason:'script_size_limit', findings:[]};
  }
  const findings = [];
  const seen = new Set();
  let scanError = feedOK && repo ? null : 'vulnerability_feed_missing_or_stale';
  if (!scanError) {
    try {
      for (const result of retire.scanFileContent(source, repo, {sha1:s=>createHash('sha1').update(s).digest('hex')})) {
        for (const vuln of result.vulnerabilities ?? []) {
          findings.push({rule:'vulnerable_library', severity:vuln.severity ?? 'medium',
            component:result.component, version:result.version, identifiers:vuln.identifiers, owasp:'A03:2025'});
        }
      }
    } catch { scanError = 'library_scan_failed'; }
  }
  function flag(rule, severity, node, owasp='A05:2025') {
    if (seen.has(rule)) return;
    seen.add(rule);
    findings.push({rule, severity, line:node?.loc?.start.line, owasp});
  }
  let tree;
  try { tree = parse(source, {ecmaVersion:'latest', sourceType:'module', locations:true}); }
  catch { try {tree = parse(source, {ecmaVersion:'latest', sourceType:'script', locations:true});}
  catch {return {complete:false, reason:'unsupported_or_invalid_javascript', findings};} }
  function name(node) {
    if (!node) return '';
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'Literal') return String(node.value);
    if (node.type === 'MemberExpression') return name(node.object)+'.'+name(node.property);
    return '';
  }
  const stack = [tree]; let count = 0;
  while (stack.length) {
    if (++count > 100000) return {complete:false, reason:'ast_budget', findings};
    const node = stack.pop();
    const target = name(node.callee);
    if (['CallExpression','NewExpression'].includes(node.type)) {
      if (/^(?:(?:window|globalThis)\.)?(?:eval|Function)$/.test(target)) flag('dynamic_code_execution','high',node);
      if (/^(?:window\.)?atob$/.test(target)) flag('encoded_payload_indicator','medium',node);
      if (['document.write','document.writeln'].includes(target)) flag('unsafe_dom_sink','medium',node);
      if (/WebAssembly\.(?:compile|instantiate)/.test(target)) flag('wasm_execution_indicator','medium',node);
      if (/^(fetch|navigator.sendBeacon|XMLHttpRequest|WebSocket)$/.test(target)) flag('network_api','info',node);
      if (['setTimeout','setInterval'].includes(target) && node.arguments[0]?.type === 'Literal' && typeof node.arguments[0].value === 'string') flag('string_timer_code','high',node);
    }
    if (node.type==='AssignmentExpression' && /\.(?:innerHTML|outerHTML)$/.test(name(node.left))) flag('unsafe_html_assignment','medium',node);
    if (node.type==='MemberExpression' && name(node)==='document.cookie') flag('cookie_access','medium',node);
    if (node.type==='Literal' && typeof node.value==='string' && /coinhive|cryptonight|stratum\+tcp|webminer/i.test(node.value)) flag('possible_cryptomining','high',node,'A08:2025');
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) for(const child of value) {if(child?.type)stack.push(child);}
      else if(value?.type)stack.push(value);
    }
  }
  return {complete:!scanError, reason:scanError, findings};
}

if (batchMode) {
  const payload = JSON.parse(input);
  const scripts = Array.isArray(payload.scripts) ? payload.scripts : [];
  if (scripts.length > 8 || scripts.some(s => typeof s !== 'string') ||
      scripts.reduce((total, s) => total + Buffer.byteLength(s), 0) > 1_500_000) process.exit(2);
  console.log(JSON.stringify(scripts.map(analyzeOne)));
} else {
  console.log(JSON.stringify(analyzeOne(input)));
}
