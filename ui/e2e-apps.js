// Walks through "App by app" in a real browser: it finds a connection that no setting mentions, allows it,
// gives each app its own rule, and tries to connect from everywhere.
// It needs a disposable cluster with Kyverno and demo/shop.yaml, and a network that follows network rules.
const { chromium } = require('playwright-core');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..'), shots = path.join(root, 'shots', 'apps');
const kc = (args, input) => {
  try { return execFileSync(process.env.KUBECTL || 'kubectl', args.split(' '), { input, stdio: ['pipe', 'pipe', 'pipe'] }).toString().trim(); }
  catch (e) { return 'FAILED ' + e.stderr; }
};
let failed = 0;
const ok = (name, pass, detail = '') => { if (!pass) failed++; console.log((pass ? 'ok    ' : 'FAIL  ') + name + (pass ? '' : '\n      ' + detail)); };

const deployment = (name, command, dns = 'ClusterFirst') => `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ${name}, namespace: books}
spec:
  selector: {matchLabels: {app: ${name}}}
  template:
    metadata: {labels: {app: ${name}}}
    spec:
      terminationGracePeriodSeconds: 0
      dnsPolicy: ${dns}
      containers:
        - name: c
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sh, -c, "${command}"]
          env: [{name: HOST, valueFrom: {secretKeyRef: {name: where, key: host}}}]
`;
// Nothing answers for it. It's here so that there's something to choose.
const FRONT = `---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata: {name: e2e-front}
spec: {controller: example.com/front}
`;
const BOOKS = `apiVersion: v1
kind: Namespace
metadata: {name: books}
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
` + deployment('ledger', 'nc -lk -p 7070 -e cat') + deployment('writer', 'while true; do sleep 1000 | nc $HOST 7070; sleep 1; done') + deployment('stranger', 'sleep 100000') + deployment('asker', 'sleep 100000', 'Default') + FRONT;
const connects = async (from, want) => { // a new rule can take a moment, so wait for what should be
  for (let i = 0; i < 8; i++) {
    const got = !kc(`exec -n books deployment/${from} -- nc -z -w 2 ledger 7070`).startsWith('FAILED');
    if (got === want) return got;
    await new Promise(r => setTimeout(r, 1500));
  }
  return !want;
};

async function main() {
  fs.rmSync(shots, { recursive: true, force: true }); fs.mkdirSync(shots, { recursive: true });
  const put = kc('apply -f -', BOOKS);
  if (put.includes('FAILED')) throw new Error(put);
  process.on('exit', () => { kc('delete ns books --wait=false'); kc('delete ingressclass e2e-front'); });
  for (const d of ['ledger', 'writer', 'stranger', 'asker']) kc(`rollout status -n books deployment/${d} --timeout=90s`);
  ok('before, a stranger can connect', await connects('stranger', true));
  const server = spawn(path.join(root, 'diamondkube'), ['-file', path.join(shots, 'diamondkube.yaml')], { stdio: ['ignore', 'pipe', 'inherit'] });
  process.on('exit', () => server.kill());
  const url = await new Promise((done, fail) => {
    let out = '';
    server.stdout.on('data', d => { out += d; const m = out.match(/http:\S+#\S+(?=\s)/); if (m) done(m[0]); });
    server.on('exit', () => fail(new Error('the wizard stopped')));
  });
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
  const p = await browser.newPage({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2 });
  const errors = [], outside = [];
  p.on('console', m => m.type() === 'error' && errors.push(m.text())); p.on('pageerror', e => errors.push(String(e)));
  p.on('request', r => !r.url().startsWith(url.split('/#')[0]) && !r.url().startsWith('data:') && outside.push(r.url()));
  const text = () => p.innerText('#content'), idle = () => p.waitForFunction(() => !state.busy, null, { timeout: 220000 });
  const shot = async n => { await p.evaluate(() => scrollTo(0, 0)); await p.waitForTimeout(350); await p.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); };
  const click = async d => { await p.click(`[data-do=${d}]`); await idle(); };
  const step = async i => { await p.locator(`[data-do=step][data-i="${i}"]:visible`).first().click({ timeout: 8000 }); await idle(); };
  const next = async () => { await p.click('#next'); await idle(); const all = p.locator('[data-do=part][data-i=all]'); if (await all.count()) await all.click(); };
  const app = name => p.evaluate(n => state.plan.network.flatMap(x => x.apps || []).find(a => a.app === 'books/Deployment/' + n), name);

  const reach = async () => { await click('asks'); await p.selectOption('[name=ask-app]', 'books/Deployment/stranger'); await idle(); const n = /(\d+) of \d+/.exec(await text())[1]; await click('home'); return n; };

  await p.goto(url); await idle();
  const before = await reach();
  await step(1); await next(); await next();
  await p.check('input[value="Audit Only"]'); await p.check('input[name=network][value=App]');
  await shot('01-choose');
  await next();
  let t = await text();
  ok('it offers to look at live connections', t.includes('Did we miss a connection?'), t);
  ok('nothing in the settings mentions the ledger', (await app('ledger')).calledBy.length === 0);
  for (let i = 0; i < 10; i++) { await click('look'); if (await p.evaluate(() => live.found?.links.some(l => l.from.endsWith('/writer')))) break; await p.waitForTimeout(1500); }
  t = await text();
  ok('it sees the hidden connection', t.includes('writer in books → ledger in books, port 7070'), t);
  await shot('02-live');
  await p.click('[data-do=link][data-from="books/Deployment/writer"]'); await idle();
  ok('you can allow it', (await app('ledger')).calledBy.length === 1 && (await app('writer')).calls.length === 1);
  await p.selectOption('[name=link-from]', 'books/Deployment/stranger'); await p.selectOption('[name=link-to]', 'books/Deployment/ledger'); await idle();
  await click('addLink');
  ok('a connection needs a port', (await text()).includes('Fill in the port'));
  await p.fill('[name=link-port]', '7070'); await click('addLink');
  ok('you can allow one that you know of', (await app('ledger')).calledBy.length === 2, await text());
  await p.click('[data-do=link][data-from="books/Deployment/stranger"]'); await idle();
  ok('and take it back', (await app('ledger')).calledBy.length === 1);
  await p.selectOption('[name=link-from]', 'books/Deployment/writer'); await p.selectOption('[name=link-to]', '>'); await idle();
  await p.fill('[name=link-site]', '198.51.100.9:443'); await shot('02-open'); await click('addLink');
  ok('the same place opens a connection to the outside', (await app('writer')).sites?.join() === '198.51.100.9:443', await text());
  await p.click('[data-do=site][data-site="198.51.100.9:443"]'); await idle();
  ok('and closes it', !(await app('writer')).sites, await text());
  await p.selectOption('[name=link-from]', '*'); await p.selectOption('[name=link-to]', 'books/Deployment/ledger'); await idle();
  await p.fill('[name=link-port]', '7070'); await click('addLink');
  ok('an app can be opened to everyone', await p.evaluate(() => state.plan.links.some(l => l.from === '*' && l.notes.length)), await text());
  await p.selectOption('[name=link-from]', 'ingress/e2e-front'); await p.selectOption('[name=link-to]', 'books/Deployment/ledger'); await idle();
  await p.fill('[name=link-port]', '7070'); await click('addLink');
  ok('visitors need the name of the site', /Fill in the name that visitors use/.test(await text()), await text());
  await p.fill('[name=link-host]', 'https://Books.example.com/shelf'); await p.fill('[name=link-cert]', 'books-cert'); await click('addLink'); await shot('02-visitors');
  ok('visitors get a way in, and it says what that means', await p.evaluate(() => { const w = state.plan.ways; return w.length === 1 && w[0].host === 'books.example.com' && !w[0].problem && state.plan.yaml.includes('secretName: books-cert') && document.body.textContent.includes('opens to everyone'); }), await text());
  await p.click('[data-do=way]'); await idle();
  ok('and it closes', await p.evaluate(() => !state.plan.ways.length && !state.plan.yaml.includes('kind: Ingress\n')), await text());
  await p.click('[data-do=link][data-from="*"]'); await idle(); // books is still unfolded, because we opened a place for it
  const box = 'input[name=site][data-ns="books/Deployment/writer"]';
  await p.fill(box, '203.0.113.0/24:5432'); await p.press(box, 'Enter'); await idle();
  ok('one app gets an address outside', (await app('writer')).sites.join() === '203.0.113.0/24:5432' && !(await app('stranger')).sites, await text());
  const blind = () => p.evaluate(() => (state.plan.network.find(n => n.namespace === 'books').blind || []).join());
  ok('it names the app that asks its node for names', await blind() === 'asker' && /doesn’t show which those are: asker\. Allow that server for each app above, such as 10\.0\.0\.2:53/.test(await text()) && await p.locator('summary', { hasText: 'Unknown name server' }).count() === 1, await text());
  await p.locator('details', { hasText: 'doesn’t show which those are' }).last().screenshot({ path: `${shots}/02-names.png` });
  const server53 = 'input[name=site][data-ns="books/Deployment/asker"]';
  await p.fill(server53, '10.0.0.2:53'); await p.press(server53, 'Enter'); await idle();
  ok('and stops once you name the server', !await blind() && /protocol: UDP[^]{0,120}cidr: 10\.0\.0\.2\/32/.test(await p.evaluate(() => state.plan.yaml)), await text());
  await p.fill(box, '0.0.0.0/0'); await p.press(box, 'Enter'); await idle();
  ok('the whole internet isn’t an address', /large part of the whole internet/.test(await text()) && (await app('writer')).sites.length === 1, await text());
  ok('the cluster’s own namespaces stay open until you choose', await p.evaluate(() => state.plan.system.length > 0 && state.plan.system.every(s => !s.on)));
  await p.locator('summary', { hasText: /^kyverno/ }).click();
  await p.click('[data-do=system][data-ns=kyverno]'); await idle();
  ok('one of them can be closed too', await p.evaluate(() => state.plan.system.filter(s => s.on).map(s => s.namespace).join()) === 'kyverno', await text());
  await shot('03-preview');
  await next(); await click('apply');
  ok('it watched the apps, and they still work', /Every app that was running still is/.test(await text()), await text());
  ok('and a new pod still works', /A new pod still starts and looks up names/.test(await text()), await text());
  ok('Kyverno’s namespace is closed', kc('get networkpolicy -n kyverno').includes('diamondkube-deny-all'));
  ok('the writer still connects', await connects('writer', true));
  ok('a stranger in the same namespace doesn’t', !await connects('stranger', false));
  ok('only the writer’s rule has the address', kc('get networkpolicy -n books -o yaml').split('203.0.113.0/24').length === 2, kc('get networkpolicy -n books -o yaml'));
  await next(); await click('proveNetwork');
  const net = await p.evaluate(() => ({ error: state.error, proofs: state.networkProof }));
  ok('the test shows that a neighbour is refused', net.proofs?.find(x => x.namespace === 'books' && x.app === 'ledger' && x.rule === 'app')?.outcome === 'blocked', JSON.stringify(net));
  ok('no connection test failed', net.proofs?.every(x => ['blocked', 'absent', 'not-tested'].includes(x.outcome)), JSON.stringify(net));
  await shot('04-proof');
  await click('home'); const after = await reach();
  ok('what an attacker could reach is worked out again after applying', +after < +before, `${before}, then ${after}`);
  await step(1);
  await p.setViewportSize({ width: 390, height: 844 });
  await step(4);
  await p.locator('summary', { hasText: /^books/ }).click();
  await shot('phone');
  ok('it fits a phone', await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await step(5); await click('undo');
  ok('undo opens it again', await connects('stranger', true));
  ok('the page itself talked to nobody else', outside.length === 0, outside.join());
  const real = errors.filter(e => !e.includes('400 (Bad Request)')); // the range that's too large
  ok('no errors in the browser', real.length === 0, real.join('\n'));
  await browser.close();
  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
