// Walks through the browser demo, as a visitor would. It needs no cluster: the page has its own.
// usage: node e2e-demo.js FOLDER, with what cmd/demo/build.sh wrote. Or an address, to test the published one.
const { chromium } = require('playwright-core');
const fs = require('fs'), http = require('http'), path = require('path');
const shots = path.join(__dirname, '../shots');
let failed = 0;
const ok = (name, pass, detail = '') => { if (!pass) failed++; console.log((pass ? 'ok    ' : 'FAIL  ') + name + (pass ? '' : '\n      ' + detail)); };

// serve answers like GitHub Pages: files, and nothing else. The demo lives in a folder there, so it does here too.
function serve(dir) {
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.gz': 'application/gzip' };
  const s = http.createServer((q, r) => {
    const name = new URL(q.url, 'http://x').pathname.replace(/^\/diamondkube\//, '') || 'index.html', file = path.join(dir, path.basename(name));
    if (!fs.existsSync(file)) { r.writeHead(404); r.end(); return; }
    r.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream', 'Content-Length': fs.statSync(file).size });
    fs.createReadStream(file).pipe(r);
  });
  return new Promise(done => s.listen(0, '127.0.0.1', () => done([`http://127.0.0.1:${s.address().port}/diamondkube/`, () => s.close()])));
}

async function main() {
  const at = process.argv[2];
  if (!at) throw new Error('say which folder or address to test');
  const [url, close] = /^https?:/.test(at) ? [at, () => {}] : await serve(path.resolve(process.env.INIT_CWD || '.', at));
  fs.mkdirSync(shots, { recursive: true });
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
  const p = await browser.newPage({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2 });
  const errors = [], outside = [];
  p.on('console', m => m.type() === 'error' && errors.push(m.text()));
  p.on('pageerror', e => errors.push(String(e)));
  p.on('request', r => { if (!r.url().startsWith(url) && !/^(data|blob):/.test(r.url())) outside.push(r.url()); });
  p.on('dialog', d => d.accept());
  const text = () => p.innerText('#content');
  const idle = () => p.waitForFunction(() => !state.busy, null, { timeout: 120000 });
  const next = async () => { await p.click('#next'); await idle(); };
  const click = async what => { await p.click(`[data-do=${what}]`); await idle(); };
  const shot = async n => { await p.evaluate(() => scrollTo(0, 0)); await p.waitForTimeout(350); await p.screenshot({ path: `${shots}/demo-${n}.png`, fullPage: true }); };

  const began = Date.now();
  await p.goto(url);
  ok('it says what it is while it loads', /pretend Kubernetes cluster/.test(await p.innerText('body')));
  await p.waitForSelector('#demo-load', { state: 'detached', timeout: 120000 }).catch(async () => { throw new Error(await p.innerText('#demo-step')); });
  await p.waitForFunction(() => state.diamond && !state.busy);
  console.log(`      ready after ${((Date.now() - began) / 1000).toFixed(1)} s`);
  ok('it always says that the cluster is made up', /the cluster is made up/.test(await p.innerText('#demo-note')));
  ok('the diamond is judged', /isn’t at Baseline yet/.test(await text()) && await p.evaluate(() => state.diamond.facets.length) === 8, await text());
  await shot('0-home');
  await p.click('[data-do=facet][data-i=vulnerabilities]'); await click('holes');
  ok('one app has a vulnerability that attackers use', /CVE-2021-44228/.test(await text()), await text());

  await p.click('h1 [data-do=home]'); await idle(); await p.click('.btn-main[data-do=step]'); await idle();
  ok('it finds the apps', /We found 8 apps/.test(await text()), await text());
  await next(); ok('Kyverno and KubeArmor are ready', /Kyverno\s+Ready/.test(await text()) && /can block on every node/.test(await text()), await text());
  await next(); await p.check('input[name=runtime][value=Block]'); await p.check('input[name=network][value=Deny]');
  await next(); ok('the preview blocks no app that runs now', /Nothing would be blocked/.test(await text()), await text());
  await click('fixes'); await click('saveFixes');
  ok('it writes the fixes', await p.evaluate(() => state.fixes.length) > 2 && !(await p.evaluate(() => state.error)), await p.evaluate(() => state.error));
  await shot('1-preview');
  await next(); const start = Date.now(); await click('apply');
  ok('the rules are on, and the apps still work', /Your rules are on/.test(await text()) && /Every app that was running still is/.test(await text()), await text());
  ok('waiting is short here', Date.now() - start < 25000, `${Date.now() - start} ms`);
  await next(); await click('prove'); await click('proveRuntime'); await click('proveNetwork');
  const proof = await p.evaluate(() => [state.proof, state.runtimeProof, state.networkProof].map(l => l.map(x => x.outcome)));
  ok('no attack gets through', proof.every(l => l.includes('blocked') && l.every(o => ['blocked', 'absent', 'not-tested'].includes(o))), JSON.stringify(proof));
  await shot('2-prove'); await p.screenshot({ path: `${shots}/demo-cover.png` }); // the picture in docs/demo.md
  await next(); await click('keep'); await click('export'); await click('exportNow');
  ok('it saves and exports', /Written to \/home\/demo\/diamondkube-infra/.test(await text()), await text());
  await p.fill('[name=slack]', 'https://hooks.slack.com/services/x').catch(() => {});
  await p.evaluate(() => { state.alerts.slack = 'https://hooks.slack.com/services/x'; }); await click('watchTest');
  ok('it admits that it can’t send messages', /no connection to the outside/.test(await p.evaluate(() => state.error)), await p.evaluate(() => state.error));
  const [d] = await Promise.all([p.waitForEvent('download'), p.click('#demo-files')]);
  const zip = fs.readFileSync(await d.path()).toString('latin1');
  ok('you can take the files with you', ['diamondkube.yaml', 'diamondkube-infra/kustomization.yaml', 'diamondkube-fixes/'].every(n => zip.includes(n)) && !zip.includes('kubeconfig'), String(zip.length));

  await p.click('h1 [data-do=home]'); await idle(); await shot('3-home');
  const level = id => p.evaluate(x => state.diamond.facets.find(f => f.id === x).level, id);
  const runIt = async () => { const b = p.locator('button', { hasText: 'Run it in the demo' }); await b.click(); await p.waitForFunction(() => /Done|Error/.test(document.querySelector('#content [role=status].font-mono')?.textContent)); return p.innerText('#content [role=status].font-mono'); };
  const look = async () => { await p.click('button:has-text("Look again")'); await idle(); };
  await p.click('li [data-do=facet][data-i=starting]');
  let said = await runIt();
  ok('a visitor can run the command that it shows', /12 policies, which only report/.test(said), said);
  await shot('4-run'); await look(); await p.click('li [data-do=facet][data-i=starting]'); said = await runIt(); await look();
  ok('Kyverno’s standard policies block now', /which block/.test(said) && await level('starting') > 0, said + '\n' + await text());
  await p.click('.btn-main[data-do=step]'); await idle(); await p.click('[data-do=step][data-i="3"]'); await idle(); await next();
  await click('fixes'); await click('saveFixes'); said = await runIt();
  ok('the fixes can be put to use', /cronjob\.batch\/analytics-job patched/.test(said) && !/Error/.test(said), said);
  await click('retest'); await p.click('h1 [data-do=home]'); await idle(); await shot('5-better');
  ok('the diamond got better', await level('network') > 0 && await level('running') > 0, await p.evaluate(() => state.diamond.facets.map(f => `${f.id} ${f.level} ${f.next?.text}`).join('\n')));
  await click('auditReport'); ok('the auditor’s report is there', await p.evaluate(() => state.report.report.standards.length) > 1);
  await p.click('.btn-main[data-do=step]'); await idle(); await p.click('[data-do=step][data-i="5"]'); await click('undo');
  ok('Undo takes everything away', /Undone/.test(await text()), await text());
  ok('nothing left the page', !outside.length, outside.join('\n'));
  const real = errors.filter(e => !/status of 400/.test(e));
  ok('the browser reported no errors', !real.length, real.join('\n'));

  const phone = await browser.newPage({ viewport: { width: 390, height: 800 } });
  await phone.goto(url); await phone.waitForFunction(() => state.diamond && !state.busy, null, { timeout: 120000 });
  ok('it fits a phone', await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await phone.route('**/demo.wasm.gz*', r => r.fulfill({ status: 503 })); await phone.reload();
  await phone.waitForFunction(() => /couldn’t start/.test(document.getElementById('demo-step')?.textContent));
  ok('it says so when it can’t start', true);
  await browser.close(); close();
  console.log(failed ? `\n${failed} checks failed` : '\nEvery check passed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
