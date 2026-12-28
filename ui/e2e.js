// Walks through the wizard in a real browser, and checks the cluster itself after each step.
// It changes the cluster kubectl points at: use a disposable one with Kyverno and demo/shop.yaml.
// If KubeArmor is running too, it also tests the protection for running apps.
const { chromium } = require('playwright-core');
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..'), shots = path.join(root, 'shots');
const kubectl = process.env.KUBECTL || 'kubectl';
const kc = args => {
  try { return execFileSync(kubectl, args.split(' '), { stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim(); }
  catch (e) { return 'FAILED ' + e.stderr; }
};
let failed = 0;
const ok = (name, pass, detail = '') => { if (!pass) failed++; console.log((pass ? 'ok    ' : 'FAIL  ') + name + (pass ? '' : '\n      ' + detail)); };
const noPolicies = () => kc('get validatingpolicies -o name') === '';

async function main() {
  fs.mkdirSync(shots, { recursive: true });
  const app = spawn(path.join(root, 'ironkube-wizard'), { stdio: ['ignore', 'pipe', 'inherit'] });
  process.on('exit', () => app.kill());
  const url = await new Promise((done, fail) => {
    let out = '';
    app.stdout.on('data', d => { out += d; const m = out.match(/http:\S+#\S+(?=\s)/); if (m) done(m[0]); });
    app.on('exit', () => fail(new Error('the wizard stopped')));
  });
  const origin = new URL(url).origin;
  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
  const p = await browser.newPage({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2 });
  const errors = [], outside = [];
  p.on('console', m => m.type() === 'error' && errors.push(m.text()));
  p.on('pageerror', e => errors.push(String(e)));
  p.on('request', r => { if (!r.url().startsWith(origin) && !/^(data|blob):/.test(r.url())) outside.push(r.url()); });
  const shot = async n => { await p.waitForTimeout(350); await p.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); };
  const text = () => p.innerText('#content');
  const idle = () => p.waitForFunction(() => !state.busy, null, { timeout: 90000 });
  const next = async () => { await p.click('#next'); await idle(); };

  await p.goto(url); await idle();
  ok('the secret is hidden from the address bar', !p.url().includes('#'));
  ok('it finds the four apps', /We found 4 apps in 4 namespaces/.test(await text()), await text());
  const armor = await p.evaluate(() => state.overview.kubearmor.ready);
  console.log('      KubeArmor running: ' + armor);
  await shot('1-connect');
  await next(); ok('Kyverno is ready', /Kyverno\s+Ready/.test(await text()), await text());
  if (armor) ok('KubeArmor is ready and its alerts can be read', /can block on every node/.test(await text()) && !/KubeArmor alerts/.test(await text()), await text());
  await shot('2-check');
  await next(); ok('runtime protection can be chosen only with KubeArmor', await p.isDisabled('input[name=runtime][value=Block]') === !armor);
  await shot('3-choose');
  await next(); ok('"Step by step" blocks no current app', /Nothing would be blocked/.test(await text()));
  await p.click('#back'); await p.check('input[value=Enforce]');
  if (armor) await p.check('input[name=runtime][value=Block]');
  ok('changing a choice locks the later steps', await p.isDisabled('[data-do=step][data-i="4"]'));
  await next(); ok('"Block now" would block three apps', /3 apps would be blocked/.test(await text()), await text());
  await shot('4-preview');
  if (armor) {
    ok('the worker keeps its shell, with a reason', /Nobody opens a shell\s+Watching\s+Its own definition uses sh/.test(await text()), await text());
    await p.click('[data-do=pick]:has-text("storefront")');
    ok('the storefront loses its shell', /Nobody opens a shell\s+Enforced/.test(await text()), await text());
    await shot('4-preview-running');
    await p.click('[data-do=pick]:has-text("analytics-job")');
    ok('it admits that KubeArmor can’t protect the job', /pods have no labels/.test(await text()), await text());
    await p.click('[data-do=pick]:has-text("legacy-worker")');
  }
  ok('nothing changed yet', noPolicies());
  await p.click('[data-do=audit]'); await idle(); ok('one namespace can be set to report only', /2 apps would be blocked/.test(await text()));
  await p.click('[data-do=audit]'); await idle(); ok('and back', /3 apps would be blocked/.test(await text()));

  await next(); ok('Apply can’t be skipped', await p.isDisabled('#next'));
  kc('create deployment late --image=nginx -n frontend --replicas=0');
  await p.click('[data-do=apply]'); await idle();
  ok('an outdated preview is refused', /changed since the preview/.test(await text()) && noPolicies(), await text());
  kc('delete deployment late -n frontend');
  await p.click('[data-do=apply]'); await idle();
  ok('the rules are on', /Your rules are on/.test(await text()), await text());
  await shot('5-apply');
  ok('Kyverno has 7 policies', kc('get validatingpolicies -o name').split('\n').length === 7);
  // Four for each app, except the job, whose pods have no labels
  if (armor) ok('KubeArmor has 12 policies', kc('get kubearmorpolicies -A -o name').split('\n').length === 12, kc('get kubearmorpolicies -A'));
  const bad = kc('run bad --image=nginx --privileged -n frontend');
  ok('kubectl can’t start a privileged pod', /ironkube-no-privileged/.test(bad), bad);
  kc('delete pod legacy-worker-0 -n batch'); await p.waitForTimeout(3000);
  const replicas = kc('get statefulset legacy-worker -n batch -o jsonpath={.status.replicas}');
  ok('a blocked app fails to restart, as the preview warned', replicas === '' || replicas === '0', replicas);

  await next(); await p.click('[data-do=prove]'); await idle();
  ok('all 7 unsafe pods are blocked', (await p.locator('.chip:text-is("Blocked")').count()) === 7, await text());
  ok('no test pod was left behind', !kc('get pods -A').includes('ironkube-test'));
  if (armor) {
    await p.click('[data-do=proveRuntime]'); await idle();
    const open = () => p.evaluate(() => state.runtimeProof.filter(x => !['blocked', 'absent', 'not-tested'].includes(x.outcome)));
    ok('attacks inside running apps are blocked', !(await open()).length, JSON.stringify(await open()));
    ok('including a shell in the storefront', await p.evaluate(() => state.runtimeProof.some(x => x.app === 'storefront' && x.rule === 'no-shell' && x.outcome === 'blocked')), await text());
    ok('nothing was left in /tmp', kc('exec -n frontend deployment/storefront -- ls /tmp') === '', kc('exec -n frontend deployment/storefront -- ls /tmp'));
  } else ok('it says that running apps weren’t tested', /Protection for running apps is off/.test(await text()));
  await shot('6-prove');
  await next(); ok('the report counts real results', /[1-9]\d* of [1-9]/.test(await text()), await text());
  await shot('7-finish');

  await p.click('#yaml-button');
  const yaml = path.join(shots, 'policies.yaml');
  fs.writeFileSync(yaml, await p.innerText('#yaml-text'));
  await p.keyboard.press('Escape');
  await p.click('[data-do=step][data-i="5"]'); await p.click('[data-do=undo]'); await idle();
  ok('Undo removes every policy', noPolicies() && (!armor || kc('get kubearmorpolicies -A -o name') === ''), await text());
  const dry = kc(`apply --dry-run=server -f ${yaml}`);
  ok('the exported YAML is accepted by the cluster', !dry.startsWith('FAILED'), dry);
  // Kubernetes waits longer after each refused start, so this can take a while
  let back = '';
  for (let i = 0; i < 90 && back !== '1'; i++) { back = kc('get statefulset legacy-worker -n batch -o jsonpath={.status.readyReplicas}'); await p.waitForTimeout(2000); }
  ok('the blocked app comes back after Undo', back === '1', back);

  const phone = await browser.newPage({ viewport: { width: 390, height: 800 } });
  await phone.goto(url); await phone.waitForFunction(() => state.overview && !state.busy);
  for (const n of [1, 2, 3, 4]) {
    ok(`step ${n} fits a phone`, await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (n < 4) { await phone.click('#next'); await phone.waitForFunction(() => !state.busy); }
  }
  ok('nothing was loaded from the internet', !outside.length, outside.join('\n'));
  ok('the browser reported no errors', !errors.length, errors.join('\n'));
  await browser.close();
  console.log(failed ? `\n${failed} checks failed` : '\nEvery check passed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
