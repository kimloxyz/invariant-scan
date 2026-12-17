// Browser detector must match invariant_scan.py exactly on the examples.
// Run: node tests/test_browser_scanner.js
const fs = require('fs'), path = require('path'), {execSync} = require('child_process');
const root = path.join(__dirname, '..');
const {scanSolidity} = require(path.join(root, 'site/assets/scanner.js'));
let fail = 0;
for (const name of ['Vulnerable', 'Safe']) {
  const p = path.join(root, 'examples', name + '.sol');
  const js = scanSolidity(fs.readFileSync(p, 'utf8'))
    .map(f => [f.rule, f.line, f.severity, f.title, f.snippet, f.why, f.invariant, f.foundry]);
  let out;
  try { out = execSync(`python3 ${path.join(root,'invariant_scan.py')} --json ${p}`, {encoding:'utf8'}); }
  catch (e) { out = e.stdout; }
  const py = JSON.parse(out).findings
    .map(f => [f.rule, f.line, f.severity, f.title, f.snippet, f.why, f.invariant, f.foundry_test]);
  const ok = JSON.stringify(js) === JSON.stringify(py);
  console.log(name, 'js=' + js.length, 'py=' + py.length, ok ? 'IDENTICAL' : 'DIFF');
  if (!ok) fail = 1;
}
process.exit(fail);
