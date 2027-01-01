// Learns from real traffic in a real browser: it hears connections that no setting mentions, allows them,
// closes everything else, and hears what's refused after that.
// It needs a disposable cluster with Kyverno, and Cilium with Hubble Relay or Calico with Whisker. For
// Cilium, DIAMONDKUBE_IMAGE names an image that the cluster can pull.
const { chromium } = require('playwright-core');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const http = require('http');
const path = require('path');

const root = path.join(__dirname, '..'), shots = path.join(root, 'shots', 'learn'), away = process.env.OUTSIDE || '1.1.1.1', mesh = !!process.env.MESH;
const kc = (args, input) => {
  try { return execFileSync(process.env.KUBECTL || 'kubectl', args.split(' '), { input, stdio: ['pipe', 'pipe', 'pipe'] }).toString().trim(); }
  catch (e) { return 'FAILED ' + e.stderr; }
};
let failed = 0;
const ok = (name, pass, detail = '') => { if (!pass) failed++; console.log((pass ? 'ok    ' : 'FAIL  ') + name + (pass ? '' : '\n      ' + detail)); };
const stranger = 'stranger-' + Date.now().toString(36); // a new one each time, because Hubble remembers the last one
const sleep = s => new Promise(r => setTimeout(r, s * 1000));

const box = command => `
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sh, -c, "${command}"]
          env: [{name: HOST, valueFrom: {secretKeyRef: {name: where, key: host}}}]`;
const deployment = (name, command, more = '') => `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ${name}, namespace: books}
spec:
  selector: {matchLabels: {app: ${name}}}
  template:
    metadata: {labels: {app: ${name}}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: c${box(command)}${more}
`;
const job = (name, schedule, command) => `---
apiVersion: batch/v1
kind: CronJob
metadata: {name: ${name}, namespace: books}
spec:
  schedule: "${schedule}"
  jobTemplate:
    spec:
      template:
        metadata: {labels: {app: ${name}}}
        spec:
          restartPolicy: Never
          containers:
            - name: c${box(command).replace(/\n/g, '\n    ')}
`;
const BOOKS = `apiVersion: v1
kind: Namespace
metadata: {name: books${mesh ? ', labels: {istio.io/dataplane-mode: ambient}' : ''}}
---
apiVersion: v1
kind: Secret
metadata: {name: where, namespace: books}
stringData: {host: ledger}
---
apiVersion: v1
kind: Service
metadata: {name: ledger, namespace: books}
spec: {selector: {app: ledger}, ports: [{port: 7070}]}
` + deployment('ledger', 'nc -lk -p 7070 -e cat', '\n          ports: [{containerPort: 7070}]') + deployment('writer', `while true; do nc -z -w 2 $HOST 7070; nc -z -w 2 ${away} 443; sleep 3; done`) + deployment(stranger, 'sleep 100000')
  + job('tick', '* * * * *', 'nc -z -w 3 $HOST 7070; sleep 1') + job('yearly', '0 0 29 2 *', 'true');

async function main() {
  fs.rmSync(shots, { recursive: true, force: true }); fs.mkdirSync(shots, { recursive: true });
  const put = kc('apply -f -', BOOKS);
  if (put.includes('FAILED')) throw new Error(put);
  process.on('exit', () => kc('delete ns books --wait=false'));
  for (const d of ['ledger', 'writer', stranger]) kc(`rollout status -n books deployment/${d} --timeout=90s`);
  const server = spawn(path.join(root, 'diamondkube'), ['-file', path.join(shots, 'diamondkube.yaml')], { stdio: ['ignore', 'pipe', 'inherit'] });
  process.on('exit', () => server.kill());
  const url = await new Promise((done, fail) => {
    let out = '';
    server.stdout.on('data', d => { out += d; const m = out.match(/http:\S+#\S+(?=\s)/); if (m) done(m[0]); });
    server.on('exit', () => fail(new Error('the wizard stopped')));
  });
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
  const p = await browser.newPage({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2 });
  const errors = [];
  p.on('console', m => m.type() === 'error' && errors.push(m.text())); p.on('pageerror', e => errors.push(String(e))); p.on('dialog', d => d.accept());
  const text = () => p.innerText('#content'), idle = () => p.waitForFunction(() => !state.busy, null, { timeout: 260000 });
  const shot = async n => { await p.evaluate(() => { document.querySelector('header').style.position = 'static'; }); await p.waitForTimeout(350); await p.locator('#learn').screenshot({ path: `${shots}/${n}.png` }); };
  const click = async d => { await p.click(`[data-do=${d}]`); await idle(); };
  const step = async i => { await p.locator(`[data-do=step][data-i="${i}"]:visible`).first().click({ timeout: 8000 }); await idle(); };
  const next = async () => { await p.click('#next'); await idle(); const all = p.locator('[data-do=part][data-i=all]'); if (await all.count()) await all.click(); };
  const seen = () => p.evaluate(() => learn.seen);
  // Asks again until something was heard
  const until = async (what, seconds = 200) => { for (const end = Date.now() + seconds * 1000; ;) { await click('learnAgain'); const s = await seen(); if (what(s) || Date.now() > end) return s; await sleep(5); } };
  const link = (s, from, to) => s?.links.find(l => l.from.endsWith('/' + from) && l.to.endsWith('/' + to));

  await p.goto(url); await idle();
  await step(1); await next(); await next();
  await p.check('input[value="Audit Only"]'); await p.check('input[name=network][value=App]'); await next();
  const calico = await p.evaluate(() => learn.seen.here);
  await shot('01-start');
  if (calico) {
    ok('with Calico, it learns on your computer', /diamondkube learn/.test(await text()), await text());
    const l = spawn(path.join(root, 'diamondkube'), ['learn'], { cwd: shots, stdio: 'inherit' });
    process.on('exit', () => l.kill());
    for (let i = 0; i < 90 && !(await seen()).since; i++) { await sleep(2); await p.evaluate(() => loadLearned().then(render)); }
  } else await click('learnStart');
  ok('it listens', !!(await seen()).since, JSON.stringify(await seen()));

  let s = await until(x => link(x, 'writer', 'ledger') && link(x, 'tick', 'ledger') && x.notRun.every(j => !j.app.endsWith('/tick')) && (calico ? x.vague.length : x.places.some(o => o.site.startsWith(away))));
  const w = link(s, 'writer', 'ledger');
  ok('it hears a connection that no setting mentions, with its port', w?.port === 7070 && !w.refused && !!w.ports === mesh, JSON.stringify(s));
  ok('it hears a job that runs for a second', !!link(s, 'tick', 'ledger'), JSON.stringify(s));
  if (calico) ok('it says which app connects outside', s.vague.some(a => a.endsWith('/writer')), JSON.stringify(s));
  else ok('it hears a place outside the cluster', s.places.some(o => o.app.endsWith('/writer') && o.site === away + ':443' && !o.refused), JSON.stringify(s));
  ok('it knows which job hasn’t run', s.notRun.some(j => j.app.endsWith('/yearly')) && !s.notRun.some(j => j.app.endsWith('/tick')), JSON.stringify(s.notRun));
  ok('it says which app it heard nothing of', s.silent.some(a => a.endsWith('/' + stranger)) && !s.silent.some(a => a.endsWith('/writer')), JSON.stringify(s.silent));
  ok('it hears nothing that isn’t there', s.links.every(l => !l.to.includes('/writer') && !l.from.includes('/ledger')) && s.places.every(o => o.app.endsWith('/writer') && o.site === away + ':443' || !o.app.startsWith('books/')), JSON.stringify(s));
  await shot('02-heard');

  await p.click('#learn [data-do=link][data-from="books/Deployment/writer"]'); await idle();
  await p.click('#learn [data-do=link][data-from="books/CronJob/tick"]'); await idle();
  ok('what you allow isn’t listed again', !/writer in books → ledger|tick in books → ledger/.test(await p.innerText('#learn')), await p.innerText('#learn'));
  await next(); await click('apply');
  ok('every app still works', /Every app that was running still is/.test(await text()), await text());
  kc(`exec -n books deployment/${stranger} -- nc -z -w 2 ledger 7070`);
  const applied = Date.now();
  await step(4);
  s = await until(x => link(x, stranger, 'ledger') && x.links.some(l => l.from.endsWith('/writer') && Date.parse(l.last) > applied));
  ok('it hears what the rules refuse', link(s, stranger, 'ledger')?.refused === true, JSON.stringify(s));
  ok('it still hears what you allowed, so the rules didn’t cut the learner off', Date.parse(link(s, 'writer', 'ledger')?.last) > applied && !link(s, 'writer', 'ledger').refused, JSON.stringify(s));
  if (!calico) ok('it hears that the place outside is refused now', s.places.some(o => o.site === away + ':443' && o.refused), JSON.stringify(s.places));
  ok('and still nothing that isn’t there', s.places.every(o => o.app.endsWith('/writer') || !o.app.startsWith('books/')), JSON.stringify(s.places));
  await shot('03-refused');

  // The watcher tells about the stranger too: on this computer with everything else, and in the cluster with Cilium.
  await step(5); await next(); await next(); await click('keep');
  const told = [];
  const slack = http.createServer((q, r) => { let b = ''; q.on('data', d => { b += d; }); q.on('end', () => { told.push(JSON.parse(b).text); r.end('ok'); }); });
  await new Promise(done => slack.listen(0, '127.0.0.1', done));
  const watcher = spawn(path.join(root, 'diamondkube'), ['watch', '-name', 'test', '-file', path.join(shots, 'diamondkube.yaml'), '-notes', path.join(shots, 'watch.json')],
    { stdio: 'inherit', env: { ...process.env, DIAMONDKUBE_SLACK_WEBHOOK: `http://127.0.0.1:${slack.address().port}/` } });
  process.on('exit', () => watcher.kill());
  const about = () => told.find(m => m.includes('Refused on test: connections') && m.includes(`${stranger} in books may not reach ledger in books, port 7070`));
  for (const end = Date.now() + 420e3; !about() && Date.now() < end; await sleep(5)) kc(`exec -n books deployment/${stranger} -- nc -z -w 2 ledger 7070`);
  ok('the watcher tells who was refused where', !!about(), JSON.stringify(told));
  ok('and only once', told.filter(m => m.includes(`${stranger} in books`)).length === 1 && !told.some(m => m.includes('writer in books may not reach ledger')), JSON.stringify(told));
  watcher.kill(); slack.close();
  if (!calico) {
    await p.click('input[name=alert-via][value=slack]'); await p.fill('input[name=alert-slack]', 'http://nobody.books.svc/'); await click('watch');
    for (const end = Date.now() + 240e3; Date.now() < end && !(await p.evaluate(() => state.watcher.ears.length)); await sleep(5)) { await p.evaluate(() => loadWatcher().then(render)); }
    ok('in the cluster, it hears from Cilium what’s refused', /It hears of refused connections from Cilium/.test(await text()), await text() + kc('logs -n diamondkube deployment/diamondkube-watcher --tail=20'));
    await click('watchStop'); await step(4);
  }

  if (!calico) {
    await click('learnStop');
    ok('you can stop it, and keep what it learned', !(await seen()).installed && !!(await seen()).since && kc('get deployment -n diamondkube diamondkube-learner').startsWith('FAILED'));
    await click('learnForget');
    ok('and forget it', !(await seen()).since, JSON.stringify(await seen()));
  }
  await step(1); await click('remove');
  ok('the page made no errors', !errors.length, errors.join('\n'));
  await browser.close();
  console.log(failed ? `${failed} failed` : 'all passed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
