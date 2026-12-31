// Takes the screenshots for docs/walkthrough.md, by really doing what that page says. Also the one of the watcher.
// It needs a disposable cluster with demo/shop.yaml, Kyverno, Cilium, Istio in ambient mode, a scanner,
// and Traefik as a gateway. It undoes everything at the end.
const { chromium } = require('playwright-core');
const { execFileSync, spawn, spawnSync } = require('child_process');
const fs = require('fs');
const http = require('http');
const path = require('path');

const root = path.join(__dirname, '..'), work = path.join(root, 'shots', 'walk');
const out = path.resolve(process.argv[2] || path.join(root, 'docs', 'images'));
const kubectl = process.env.KUBECTL || 'kubectl', program = path.join(root, 'diamondkube');
const kc = (...args) => execFileSync(kubectl, args.join(' ').split(' '), { stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim();
const shop = path.join(root, 'demo', 'shop.yaml'), meshed = ['payments', 'frontend', 'batch'];
const must = (what, yes, detail = '') => { if (!yes) throw new Error(what + '\n' + detail); console.log('ok    ' + what); };

async function main() {
  fs.rmSync(work, { recursive: true, force: true }); fs.mkdirSync(work, { recursive: true }); fs.mkdirSync(out, { recursive: true });
  kc('apply -f', shop); kc('replace -f', shop); // replace also takes earlier fixes off
  for (const n of meshed) kc('label namespace', n, 'istio.io/dataplane-mode=ambient --overwrite');
  for (const w of ['payments deployment/checkout-api', 'batch statefulset/legacy-worker', 'frontend deployment/storefront']) kc('rollout status --timeout=120s -n', w);

  const file = path.join(work, 'diamondkube.yaml');
  const app = spawn(program, ['-file', file], { stdio: ['ignore', 'pipe', 'inherit'] });
  process.on('exit', () => app.kill());
  const url = await new Promise(done => { let all = ''; app.stdout.on('data', d => { all += d; const m = all.match(/http:\S+#\S+(?=\s)/); if (m) done(m[0]); }); });
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
  const p = await browser.newPage({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 2 });
  const idle = () => p.waitForFunction(() => !state.busy, null, { timeout: 400000 });
  const click = async s => { await p.locator(s + ':visible').first().click(); await idle(); };
  const text = () => p.innerText('#content');
  // Each picture starts at what it's about.
  const shot = async (name, at, height = 860) => {
    await p.setViewportSize({ width: 1280, height });
    await p.evaluate(() => { document.activeElement?.blur(); scrollTo(0, 0); });
    if (at) await p.locator(at).first().evaluate(e => scrollTo(0, e.getBoundingClientRect().top + scrollY - 90));
    await p.mouse.move(0, 0); await p.waitForTimeout(400);
    await p.screenshot({ path: path.join(out, name + '.png') });
    console.log('      ' + name);
  };
  const open = async (from, to, port, host) => {
    await p.selectOption('[name=link-from]', from); await idle();
    await p.selectOption('[name=link-to]', to); await idle();
    await p.fill('[name=link-port]', port);
    if (host) await p.fill('[name=link-host]', host);
    await click('[data-do=addLink]');
  };

  try {
    await p.goto(url); await idle();
    must('the shop starts unprotected', /isn’t at Baseline yet/.test(await text()), await text());
    await shot('01-home', null, 1130);
    await click('[data-do=asks]');
    await p.selectOption('[name=ask-app]', 'frontend/Deployment/storefront'); await idle();
    await shot('02-attacker-before');
    await click('h1 [data-do=home]');

    await click('.btn-main[data-do=step]'); await shot('03-connect');
    await click('#next'); await click('#next');
    await p.check('input[name=profile][value=Production]'); await p.check('input[value=Enforce]');
    await p.check('input[name=network][value=App]'); await p.check('input[name=mesh][value=Limit]');
    await shot('04-choose', null, 1290);
    await click('#next');
    must('three apps would be blocked', /3 apps would be blocked/.test(await text()), await text());
    await shot('05-preview');

    await click('[data-do=fixes]'); await click('[data-do=pick]:has-text("checkout-api")');
    await shot('06-fixes', 'h2:has-text("checkout-api"), h3:has-text("checkout-api")');
    await click('[data-do=saveFixes]');
    for (const line of (await p.innerText('#fix-commands')).split('\n')) {
      const r = spawnSync(kubectl, line.trim().split(' ').slice(1), { cwd: work, encoding: 'utf8' });
      must(line, r.status === 0, r.stderr);
    }
    kc('rollout status --timeout=120s -n payments deployment/checkout-api'); kc('rollout status --timeout=120s -n batch statefulset/legacy-worker');
    await click('[data-do=retest]');
    await click('[data-do=pick]:has-text("analytics-job")'); await click('[data-do=audit]');
    must('nothing would be blocked any more', /Nothing would be blocked/.test(await text()), await text());

    await click('[data-do=part][data-i=links]');
    await open('batch/StatefulSet/legacy-worker', 'payments/Deployment/checkout-api', '8080');
    await open('gateway/traefik/traefik-gateway', 'frontend/Deployment/storefront', '8080', 'shop.example.com');
    must('both connections are open', await p.evaluate(() => state.plan.links.length === 1 && state.plan.ways.length === 1 && !state.plan.ways[0].problem), await p.evaluate(() => JSON.stringify([state.plan.links, state.plan.ways, state.error])));
    await shot('07-connections', 'text=Open a connection');

    await click('#next'); await click('[data-do=apply]');
    must('the rules are on and the shop still works', /Every app that was running still is/.test(await text()), await text());
    await shot('08-apply');
    await click('#next'); await click('[data-do=prove]'); await click('[data-do=proveNetwork]');
    const bad = await p.evaluate(() => [...state.proof, ...state.networkProof].filter(x => !['blocked', 'absent', 'not-tested'].includes(x.outcome)));
    must('every attack was refused', !bad.length, JSON.stringify(bad));
    await shot('09-prove');
    await click('#next'); await click('[data-do=keep]'); await click('[data-do=exportZip]');
    await shot('10-keep', null, 370);
    // The watcher's test message really goes out, to a stand-in for Slack on this computer.
    const slack = await new Promise(done => { const s = http.createServer((q, r) => { q.resume(); r.end('ok'); }).listen(0, '127.0.0.1', () => done(s)); });
    await p.fill('[name=alert-slack]', `http://127.0.0.1:${slack.address().port}/services/x`); await click('[data-do=watchTest]');
    must('the test message arrived', /Did it arrive/.test(await text()), await text());
    slack.close(); await shot('watcher', 'text=Hear about it when something changes', 560);
    await click('h1 [data-do=home]'); await click('li [data-do=facet][data-i=network]');
    await shot('11-home-after', null, 1130);
    await click('[data-do=asks]');
    await p.selectOption('[name=ask-app]', 'frontend/Deployment/storefront'); await idle();
    must('the storefront reaches only what it needs now', /2 of 8/.test(await text()) && !/any port/.test(await text()), await text());
    await shot('12-attacker-after');

    // What the page shows as the output of a terminal
    const check = () => spawnSync(program, ['check', '-file', file], { encoding: 'utf8' }).stdout;
    const say = [check()];
    kc('delete networkpolicy -n payments diamondkube-deny-all'); say.push(check());
    say.push(spawnSync(program, ['check', '-file', file, '-restore'], { encoding: 'utf8' }).stdout);
    fs.writeFileSync(path.join(work, 'check.txt'), say.join('\n=====\n'));
  } catch (e) {
    await p.screenshot({ path: path.join(work, 'failed.png'), fullPage: true });
    throw e;
  } finally {
    await p.evaluate(() => call('undo', {})).catch(() => {});
    spawnSync(kubectl, ['replace', '-f', shop]);
    for (const n of meshed) spawnSync(kubectl, ['label', 'namespace', n, 'istio.io/dataplane-mode=ambient', '--overwrite']);
    await browser.close(); app.kill();
  }
}
main().then(() => process.exit(0), e => { console.error(e); process.exit(1); });
