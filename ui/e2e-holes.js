// Walks from a known vulnerability to a cluster that refuses it, in a real browser: the scanner's
// reports, the rule, the watcher's messages, the newer image. It changes the cluster kubectl points
// at: use a disposable one with Kyverno, a scanner, demo/shop.yaml and demo/old-image.yaml.
// DIAMONDKUBE_IMAGE names the watcher's image, which the cluster must have already.
const { chromium } = require('playwright-core');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const root = path.join(__dirname, '..'), shots = path.join(root, 'shots', 'holes');
const kc = args => {
  try { return execFileSync(process.env.KUBECTL || 'kubectl', args.split(' '), { stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim(); }
  catch (e) { return 'FAILED ' + e.stderr; }
};
const sleep = s => new Promise(r => setTimeout(r, s * 1000));
let failed = 0;
const ok = (name, pass, detail = '') => { if (!pass) failed++; console.log((pass ? 'ok    ' : 'FAIL  ') + name + (pass ? '' : '\n      ' + detail)); };

async function main() {
  fs.rmSync(shots, { recursive: true, force: true }); fs.mkdirSync(shots, { recursive: true });
  const got = [];
  const slack = http.createServer((q, a) => { let b = ''; q.on('data', d => { b += d; }); q.on('end', () => { got.push(JSON.parse(b).text); a.end('ok'); }); });
  await new Promise(r => slack.listen(+process.env.DIAMONDKUBE_TEST_PORT || 0, '0.0.0.0', r));
  const ip = process.env.DIAMONDKUBE_TEST_HOST || Object.values(os.networkInterfaces()).flat().find(i => i.family === 'IPv4' && !i.internal).address;
  const all = () => got.join('\n---\n') || 'no messages';
  const wait = async (what, seconds) => { for (let i = 0; i < seconds && !got.some(m => m.includes(what)); i++) await sleep(1); return got.filter(m => m.includes(what)).length; };

  const app = spawn(path.join(root, 'diamondkube'), ['-file', path.join(shots, 'diamondkube.yaml')], { stdio: ['ignore', 'pipe', 'inherit'] });
  process.on('exit', () => app.kill());
  const url = await new Promise((done, fail) => {
    let out = '';
    app.stdout.on('data', d => { out += d; const m = out.match(/http:\S+#\S+(?=\s)/); if (m) done(m[0]); });
    app.on('exit', () => fail(new Error('the wizard stopped')));
  });
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
  const p = await browser.newPage({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2 });
  const errors = [];
  p.on('console', m => m.type() === 'error' && errors.push(m.text())); p.on('pageerror', e => errors.push(String(e)));
  p.on('dialog', d => d.accept());
  const text = () => p.innerText('#content'), idle = () => p.waitForFunction(() => !state.busy, null, { timeout: 240000 });
  const shot = async n => { await p.evaluate(() => scrollTo(0, 0)); await p.waitForTimeout(350); await p.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); };
  const step = async i => { await p.click(`[data-do=step][data-i="${i}"]`); await idle(); };
  const next = async () => { await p.click('#next'); await idle(); const all = p.locator('[data-do=part][data-i=all]'); if (await all.count()) await all.click(); };
  const holes = () => p.evaluate(() => call('vulnerabilities', null, 'GET'));
  const facet = () => p.evaluate(async () => (await call('diamond', null, 'GET')).facets.find(f => f.id === 'vulnerabilities'));

  await p.goto(url); await idle();
  await p.evaluate(() => call('remove', {})); // from a run that stopped halfway
  let put = '';
  for (let i = 0; i < 20; i++) { put = kc(`apply -f ${path.join(root, 'demo', 'old-image.yaml')}`); if (!put.startsWith('FAILED')) break; await sleep(1); } // the old rule needs a moment to go
  kc('rollout status -n catalog deployment/catalog --timeout=60s');
  let v;
  for (let i = 0; i < 180; i++) { v = await holes(); if (v.apps.every(a => a.scanned)) break; await sleep(3); }
  const catalog = v.apps.find(a => a.name === 'catalog');
  ok('the scanner looked at every app', v.apps.every(a => a.scanned), JSON.stringify(v.apps.filter(a => !a.scanned).map(a => a.images)));
  ok('the exploited one comes first', v.apps[0].name === 'catalog' && catalog.exploited === 2 && !!catalog.outside, JSON.stringify(v.apps.map(a => [a.name, a.exploited, a.outside])));

  await p.click('[data-do=home]').catch(() => {}); await p.evaluate(() => go(0)); await idle();
  await p.click('li [data-do=facet][data-i=vulnerabilities]');
  let f = await facet();
  ok('the facet is at the baseline, and names the app', f.level === 1 && /1 app has a vulnerability that attackers are known to use: catalog/.test(await text()), JSON.stringify(f));
  await shot('facet');
  await p.click('[data-do=holes]'); await idle();
  ok('the page shows what to do', /CVE-2023-44487/.test(await text()) && /Fixed in 1\.51\.0-r2/.test(await text()) && /Reachable from outside/.test(await text()) && /None of DiamondKube’s protections/.test(await text()) && !!catalog.images[0].newer?.image, await text());
  await shot('page');
  await p.setViewportSize({ width: 390, height: 844 });
  ok('it fits on a phone', await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), String(await p.evaluate(() => document.documentElement.scrollWidth)));
  await shot('page-phone'); await p.setViewportSize({ width: 1360, height: 900 });
  await p.click('[data-do=leave]');
  ok('and leads back', /the levels/i.test(await text()), await text());

  ok('our strictest rules let the scanner work', await p.evaluate(async () => (await call('plan', { ...answers(), profile: 'Production', strictness: 'Enforce' })).results.filter(r => r.namespace === 'trivy-system').map(r => `${r.kind} ${r.blocked}`).join()) === 'Deployment false,Job false');

  // Two weeks to update, then at once.
  await p.click('.btn-main[data-do=step]'); await idle(); await next();
  ok('the check finds the scanner', /Trivy Operator looks for known vulnerabilities|Kubescape looks for known vulnerabilities/.test(await text()), await text());
  await next();
  await p.check('input[value=Dev]'); await p.check('input[value=Enforce]'); await p.check('input[name=exploited][value=Later]');
  await shot('choose');
  await next();
  await p.click('[data-do=pick]:has-text("catalog")');
  ok('the preview says from which day', /Would be blocked from \d+ \w+/.test(await text()) && /Blocks from/.test(await text()) && /CVE-2023-44487/.test(await text()), await text());
  await shot('preview-later');
  await step(3); await p.check('input[name=exploited][value=Now]');
  // Only Trivy Operator can also scan an image before it starts.
  const first = v.scanner === 'Trivy Operator';
  ok('new images can wait for their scan, if the scanner can do that', await p.isEnabled('input[name=scanFirst][value=On]') === first, await text());
  if (first) await p.check('input[name=scanFirst][value=On]');
  await next(); await next();
  ok('the step before turning it on says what that needs', /start that too: without it, new images don’t start at all/.test(await text()) === first, await text());
  await step(4); await p.click('[data-do=pick]:has-text("catalog")');
  ok('at once is at once', await p.evaluate(() => state.plan.results.find(r => r.name === 'catalog').blocked) && !/Blocks from/.test(await text()), await text());
  await p.click('[data-do=fixes]'); await idle();
  const newer = catalog.images[0].newer.image;
  ok('the fix is the newer image, and the cluster takes it', (await text()).includes(newer) && /Your cluster accepts it/.test(await text()), await text());
  await shot('fix');
  await next(); await p.click('[data-do=apply]'); await idle(); await next();
  await p.click('[data-do=prove]'); await idle();
  ok('the test attack is stopped', await p.evaluate(() => state.proof.find(x => x.rule === 'no-exploited-images')?.outcome) === 'blocked', await text());
  if (first) ok('and so is an image that nobody has scanned', await p.evaluate(() => state.proof.find(x => x.rule === 'scanned-images')?.outcome) === 'blocked', await text());
  kc('delete pod -n catalog -l app=catalog');
  let events = '';
  for (let i = 0; i < 20 && !/attackers know how to break into/.test(events); i++) { events = kc('get events -n catalog -o jsonpath={.items[*].message}'); await sleep(1); }
  ok('a new copy can’t start', /attackers know how to break into/.test(events), events);

  await next(); await p.click('[data-do=keep]'); await idle();
  await p.fill('[name=alert-slack]', `http://${ip}:${slack.address().port}/services/x`); await p.click('[data-do=watch]'); await idle();
  ok('the watcher starts', /checks every minute/.test(await text()), await text());
  ok('the watcher tells about both', await wait('Attackers can use 2 vulnerabilities in your apps', 100) === 1 && /CVE-2023-4863/.test(all()) && /catalog in catalog/.test(all()), all() + kc('logs -n diamondkube deployment/diamondkube-watcher --tail=20'));
  for (let i = 0; i < 40; i++) { f = await facet(); if (f.level === 3) break; await sleep(3); } // the scanner looks at the watcher too
  ok('that is zero trust, with one app to update', f.level === 3 && /Update catalog/.test(f.next.text), JSON.stringify(f));
  const list = kc('get configmap -n diamondkube diamondkube-exploited -o jsonpath={.data.refused}');
  ok('starting the watcher kept the list', /nginx:1\.25\.1-alpine/.test(list), list);
  await p.click('[data-do=export]'); await idle(); await p.click('[data-do=exportNow]'); await idle();
  const done = kc(`apply -k ${path.join(shots, 'diamondkube-infra')}`), after = kc('get configmap -n diamondkube diamondkube-exploited -o jsonpath={.data.refused}');
  ok('so does applying the export', !done.startsWith('FAILED') && /nginx:1\.25\.1-alpine/.test(after), done + after);

  kc(`set image -n catalog deployment/catalog web=${newer}`);
  if (first) {
    let gates = '';
    for (let i = 0; i < 20 && !gates.includes('diamondkube.io/scan'); i++) { gates = kc('get pods -n catalog -l app=catalog -o jsonpath={.items[*].spec.schedulingGates[*].name}'); await sleep(1); }
    ok('it waits for its scan first', gates.includes('diamondkube.io/scan'), gates);
  }
  const rolled = kc('rollout status -n catalog deployment/catalog --timeout=400s');
  ok('the newer image starts', /successfully rolled out/.test(rolled), rolled + kc('get pods -n catalog -o yaml') + kc('logs -n diamondkube deployment/diamondkube-watcher --tail=20'));
  for (let i = 0; i < 100; i++) { v = await holes(); if (v.apps.find(a => a.name === 'catalog').scanned) break; await sleep(3); }
  const now = v.apps.find(a => a.name === 'catalog');
  ok('the scanner agrees that it’s better', now.scanned && now.exploited === 0, JSON.stringify(now));
  // The watcher compares everything every 15 minutes, and when it starts. It remembers what it said.
  kc('delete pod -n diamondkube -l app.kubernetes.io/name=diamondkube-watcher');
  ok('the watcher says that they’re gone', await wait('No longer in your apps', 100) === 1, all() + kc('logs -n diamondkube deployment/diamondkube-watcher --tail=20'));
  ok('and said each thing once', got.filter(m => m.includes('Attackers can use')).length === 1 && !got.some(m => m.includes('stopped working')), all());
  const later = kc('get configmap -n diamondkube diamondkube-exploited -o jsonpath={.data.refused}');
  ok('the old image stays refused', /nginx:1\.25\.1-alpine/.test(later), later);
  await p.evaluate(() => go(0)); await idle(); await p.click('li [data-do=facet][data-i=vulnerabilities]');
  if (first) ok('the facet says that new images wait', /A new image waits until it was scanned/.test(await text()), await text());
  await shot('done');

  await p.click('.btn-main[data-do=step]'); await idle(); await p.click('[data-do=remove]'); await idle();
  const left = kc('get deployments,configmaps -n diamondkube -l app.kubernetes.io/managed-by=diamondkube -o name') + kc('get validatingpolicies -l app.kubernetes.io/managed-by=diamondkube -o name');
  ok('removing takes the list and the watcher too', left === '', left);
  const gone = kc('get configmaps -n diamondkube -l diamondkube.io/list=scanned -o name') + kc('get clusterroles,clusterrolebindings -o name').split('\n').filter(n => n.includes('diamondkube-release')).join() + kc('get mutatingpolicies.policies.kyverno.io -l app.kubernetes.io/managed-by=diamondkube -o name');
  ok('and what let new images wait', gone === '', gone);
  ok('the browser reported no errors', errors.length === 0, errors.join('\n'));
  await browser.close(); slack.close();
  console.log(failed ? `\n${failed} checks failed` : '\nEvery check passed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
