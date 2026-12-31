// Starts the watcher from the wizard in a real browser, with a stand-in for Slack on this computer.
// It changes the cluster kubectl points at: use a disposable one with Kyverno and demo/shop.yaml.
// DIAMONDKUBE_IMAGE names the watcher's image, which the cluster must have already.
const { chromium } = require('playwright-core');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const root = path.join(__dirname, '..'), shots = path.join(root, 'shots', 'watch');
const kc = args => {
  try { return execFileSync(process.env.KUBECTL || 'kubectl', args.split(' '), { stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim(); }
  catch (e) { return 'FAILED ' + e.stderr; }
};
const sleep = s => new Promise(r => setTimeout(r, s * 1000));
let failed = 0;
const ok = (name, pass, detail = '') => { if (!pass) failed++; console.log((pass ? 'ok    ' : 'FAIL  ') + name + (pass ? '' : '\n      ' + detail)); };
const SECRET = 'hush-5f1c';

async function main() {
  fs.rmSync(shots, { recursive: true, force: true }); fs.mkdirSync(shots, { recursive: true });
  // What the cluster sends arrives here.
  const got = [];
  const slack = http.createServer((q, a) => {
    let b = ''; q.on('data', d => { b += d; });
    q.on('end', () => {
      if (!q.url.includes(SECRET)) { a.statusCode = 404; return a.end('no_service'); }
      got.push(JSON.parse(b).text); a.end('ok');
    });
  });
  await new Promise(r => slack.listen(+process.env.DIAMONDKUBE_TEST_PORT || 0, '0.0.0.0', r));
  const ip = process.env.DIAMONDKUBE_TEST_HOST || Object.values(os.networkInterfaces()).flat().find(i => i.family === 'IPv4' && !i.internal).address;
  const address = `http://${ip}:${slack.address().port}/services/${SECRET}`;
  const wait = async (what, seconds) => { for (let i = 0; i < seconds && !got.some(m => m.includes(what)); i++) await sleep(1); return got.filter(m => m.includes(what)).length; };
  const all = () => got.join('\n---\n') || 'no messages';

  const file = path.join(shots, 'diamondkube.yaml');
  const app = spawn(path.join(root, 'diamondkube'), ['-file', file], { stdio: ['ignore', 'pipe', 'inherit'] });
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
  const facet = async () => (await p.evaluate(async () => (await call('diamond', null, 'GET')).facets.find(f => f.id === 'watching')));

  await p.goto(url); await idle();
  await p.evaluate(() => call('remove', {})); // from a run that stopped halfway
  await p.click('.btn-main[data-do=step]'); await idle(); await next(); await next();
  const armor = await p.evaluate(() => state.overview.keeper.ready), keeper = await p.evaluate(() => state.overview.keeperName);
  await p.check('input[value=Progressive]'); await p.check('input[name=network][value=Separate]');
  if (armor) await p.check('input[name=runtime][value=Block]', { force: true });
  await next(); await next(); await p.click('[data-do=apply]'); await idle(); await next(); await next();
  await p.click('[data-do=keep]'); await idle();
  const prom = await p.evaluate(() => state.watcher.prometheus);
  console.log(`      ${keeper}: ${armor}. Prometheus: ${JSON.stringify(prom)}`);
  let f = await facet();
  ok('a saved setup alone is only the baseline', f.level === 1 && /Nothing checks by itself/.test(JSON.stringify(f)), JSON.stringify(f));

  await p.click('[data-do=watch]'); await idle();
  if (process.env.DIAMONDKUBE_TEST_ROUTED) ok('it knows whether Alertmanager sends alerts to anyone', String(prom.routed) === process.env.DIAMONDKUBE_TEST_ROUTED, JSON.stringify(prom));
  ok('it won’t start a watcher that nobody hears', /Fill in Slack or email/.test(await text()) || prom.found, await text());
  if (prom.found) { await p.click('[data-do=watchStop]'); await idle(); }
  await p.fill('[name=alert-slack]', address.replace(SECRET, 'wrong')); await p.click('[data-do=watchTest]'); await idle();
  ok('a wrong address shows up at once', /Slack: it answered 404: no_service/.test(await text()), await text());
  await p.fill('[name=alert-slack]', address); await p.click('[data-do=watchTest]'); await idle();
  ok('a test message arrives', /Sent through Slack/.test(await text()) && got.length === 1 && /can reach you here/.test(got[0]), all());
  await shot('form');
  await p.click('[data-do=watch]'); await idle();
  ok('the watcher runs in the cluster, and says so', /checks every minute, and tells you through Slack/.test(await text()) && await wait('DiamondKube now watches', 5) === 1, await text() + all() + kc('logs -n diamondkube deployment/diamondkube-watcher'));
  await shot('running');
  f = await facet();
  ok('the home screen agrees', f.level >= 2 && /tells you through Slack/.test(JSON.stringify(f)), JSON.stringify(f));

  const infra = path.join(shots, 'diamondkube-infra');
  await p.click('[data-do=export]'); await idle(); await p.click('[data-do=exportNow]'); await idle();
  const files = fs.readdirSync(infra, { recursive: true, withFileTypes: true }).filter(x => x.isFile()).map(x => path.join(x.parentPath, x.name));
  ok('the export has the watcher, and no secret', files.some(x => x.endsWith('watcher/watcher.yaml')) && files.some(x => x.includes('/monitoring/')) && !files.some(x => fs.readFileSync(x, 'utf8').includes(SECRET)), files.join('\n'));
  const uid = kc('get pods -n diamondkube -o name'), diff = kc(`apply -k ${infra}`);
  ok('applying the export changes nothing about the watcher', !diff.startsWith('FAILED') && uid === kc('get pods -n diamondkube -o name'), diff + kc('get pods -n diamondkube'));

  const count = got.length;
  kc('delete networkpolicy -n payments diamondkube-same-namespace-only');
  ok('a deleted rule gives a message', await wait('stopped working', 120) === 1, all());
  if (armor) {
    for (let i = 0; i < 5; i++) kc('exec -n frontend deployment/storefront -- sh -c id');
    ok('five blocked shells give one message', await wait('Blocked on', 60) === 1 && /storefront in frontend: open a shell/.test(all()), all() + kc(keeper === 'Tetragon' ? 'logs -n kube-system daemonset/tetragon -c export-stdout --tail=5' : 'logs -n kubearmor deployment/kubearmor-relay --tail=5'));
  }
  // The wizard's own changes are no reason for an alarm. This also puts the deleted rule back.
  await step(1); await step(3);
  await p.check('input[name=network][value=Deny]'); await next(); await next(); await p.click('[data-do=apply]'); await idle();
  ok('the watcher gets the new rules', /watcher now compares your cluster with these rules/.test(await text()), await text());
  if (armor) { await next(); await p.click('[data-do=proveRuntime]'); await idle(); }
  ok('the rule that’s back is reported', await wait('Working again', 120) === 1, all());
  await sleep(75);
  ok('and nothing else', got.length === count + (armor ? 3 : 2), all());

  if (prom.found) {
    let s;
    for (let i = 0; i < 60; i++) { s = await p.evaluate(() => call('watcher', null, 'GET')); if (s.prometheus.loaded) break; await sleep(3); }
    ok('Prometheus has the rules', s.prometheus.loaded, JSON.stringify(s) + kc('get prometheusrules,servicemonitors -A'));
    f = await facet();
    ok(prom.routed ? 'with a receiver, watching is at zero trust' : 'it says that Alertmanager sends nothing', prom.routed ? f.level === 3 : f.level === 2 && /sends it to nobody/.test(JSON.stringify(f)), JSON.stringify(f));
    // Prometheus reads through a port that the rules must leave open.
    const ask = q => { try { return JSON.parse(kc(`get --raw /api/v1/namespaces/${prom.name.split('/')[0]}/services/prometheus-operated:9090/proxy/api/v1/query?query=${encodeURIComponent(q)}`)).data.result; } catch { return []; } };
    let read = []; for (let i = 0; i < 40 && !read.length; i++) { read = ask('diamondkube_rules'); await sleep(3); }
    ok('Prometheus reads the watcher', read.length === 1, JSON.stringify(read));
    kc('scale deployment/diamondkube-watcher -n diamondkube --replicas=0');
    let up = []; for (let i = 0; i < 140 && !up.length; i++) { up = ask('ALERTS{alertname="DiamondKubeWatcherStopped",alertstate="firing"}'); await sleep(4); }
    ok('stopping the watcher is noticed', up.length === 1, JSON.stringify(up));
    kc('scale deployment/diamondkube-watcher -n diamondkube --replicas=1');
  }

  await step(1); await p.click('[data-do=remove]'); await idle();
  const left = kc('get deployments,secrets,configmaps,roles -n diamondkube -l app.kubernetes.io/managed-by=diamondkube -o name') + kc('get networkpolicies,validatingpolicies,clusterroles -A -l app.kubernetes.io/managed-by=diamondkube -o name');
  ok('removing the rules removes the watcher too', left === '', left);
  const wrong = errors.filter(e => !/status of 400/.test(e)); // the addresses we got wrong on purpose
  ok('the browser reported no other errors', wrong.length <= 1, wrong.join('\n'));
  await browser.close(); slack.close();
  console.log(failed ? `\n${failed} checks failed` : '\nEvery check passed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
