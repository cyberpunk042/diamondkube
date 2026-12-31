// Walks through the wizard in a real browser, and checks the cluster itself after each step.
// It changes the cluster kubectl points at: use a disposable one with Kyverno and demo/shop.yaml.
// If KubeArmor or Tetragon is running too, it also tests the protection for running apps.
const { chromium } = require('playwright-core');
const { execFileSync, spawn, spawnSync } = require('child_process');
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
const noPolicies = () => kc('get validatingpolicies,imagevalidatingpolicies -o name') === '' && !kc('get validatingadmissionpolicies,validatingadmissionpolicybindings -o name').includes('diamondkube-');

// A repository with the shop in it. The real git reaches it through a stand-in for SSH, which runs the command here.
const REPO = 'git@git.example.com:infra.git';
let git;
function repository() {
  const top = path.join(shots, 'git'), work = path.join(top, 'work');
  fs.rmSync(top, { recursive: true, force: true }); fs.mkdirSync(path.join(work, 'apps'), { recursive: true });
  Object.assign(process.env, { GIT_CONFIG_GLOBAL: path.join(top, 'config'), GIT_SSH_VARIANT: 'simple', REPOS: top,
    GIT_SSH_COMMAND: 'f() { for x; do :; done; cd "$REPOS" && eval "git ${x#git-}"; }; f' });
  const at = (...args) => execFileSync('git', ['-C', top, ...args], { encoding: 'utf8' });
  at('config', '--global', 'user.name', 'Test'); at('config', '--global', 'user.email', 'test@example.com');
  fs.copyFileSync(path.join(root, 'demo/shop.yaml'), path.join(work, 'apps/shop.yaml'));
  at('init', '-q', '-b', 'main', 'work'); at('-C', 'work', 'add', '-A'); at('-C', 'work', 'commit', '-qm', 'The shop');
  at('clone', '-q', '--bare', 'work', 'infra.git');
  return (...args) => at('-C', 'infra.git', ...args);
}

async function main() {
  fs.mkdirSync(shots, { recursive: true });
  git = repository();
  const file = path.join(shots, 'diamondkube.yaml'), program = path.join(root, 'diamondkube');
  fs.rmSync(file, { force: true }); fs.rmSync(path.join(shots, 'diamondkube-history.json'), { force: true }); for (const d of ['diamondkube-fixes', 'diamondkube-infra']) fs.rmSync(path.join(shots, d), { recursive: true, force: true });
  const app = spawn(program, ['-file', file], { stdio: ['ignore', 'pipe', 'inherit'] });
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
  const shot = async n => { await p.evaluate(() => scrollTo(0, 0)); await p.waitForTimeout(350); await p.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); };
  const text = () => p.innerText('#content');
  const idle = () => p.waitForFunction(() => !state.busy, null, { timeout: 90000 });
  const difference = async () => await p.locator('#diff').count() ? p.innerText('#diff') : '';
  const next = async () => { await p.click('#next'); await idle(); const all = p.locator('[data-do=part][data-i=all]'); if (await all.count()) await all.click(); };

  await p.goto(url); await idle();
  ok('the secret is hidden from the address bar', !p.url().includes('#'));
  await shot('0-home');
  const facets = await p.evaluate(() => state.diamond.facets.map(f => f.id + ' ' + f.level).join());
  ok('it judges eight facets, and starts with the biggest gap', /isn’t at Baseline yet/.test(await text()) && /Do this first\s+Starting apps/i.test(await text()) && facets.split(',').length === 8, facets);
  ok('it knows which app the official standard would refuse', /Baseline standard would refuse 1 app: analytics-job/.test(await text()), await text());
  ok('it gives the command for Kyverno’s own policies', /helm install kyverno-policies .*--version 3\.10\.0/.test(await text()), await text());
  ok('the home screen has no empty buttons', !await p.isVisible('#next') && !await p.isVisible('#back'));
  await p.click('li [data-do=facet][data-i=network]');
  ok('it sees that apps can reach the internet', /Apps can connect to anything, including the internet, from: batch/.test(await text()), await text());
  await p.click('.btn-main[data-do=step]'); await idle();
  // With a real Calico or Istio, their own parts are there too.
  const more = await p.evaluate(() => state.overview.namespaces.filter(n => /^(calico|tigera|istio)-/.test(n.name)).reduce((sum, n) => [sum[0] + n.workloads, sum[1] + 1], [0, 0]));
  ok('it finds the four apps', (await text()).includes(`We found ${4 + more[0]} apps in ${4 + more[1]} namespaces`), await text());
  const armor = await p.evaluate(() => state.overview.keeper.ready), keeper = await p.evaluate(() => state.overview.keeperName);
  console.log(`      ${keeper} running: ${armor}`);
  const limits = () => kc(`get ${keeper === 'Tetragon' ? 'tracingpoliciesnamespaced' : 'kubearmorpolicies'} -A -o name`).split('\n').filter(Boolean).length;
  await shot('1-connect');
  await next(); ok('Kyverno is ready', /Kyverno\s+Ready/.test(await text()), await text());
  if (armor) ok(keeper + ' is ready and its alerts can be read', /can block on every node|whether it really loaded/.test(await text()) && !(await text()).includes(keeper + ' alerts'), await text());
  await shot('2-check');
  await next(); ok('runtime protection can be chosen only with a tool for it', await p.isDisabled('input[name=runtime][value=Block]') === !armor);
  await shot('3-choose');
  await next(); ok('"Step by step" blocks no current app', /Nothing would be blocked/.test(await text()));
  await p.click('#back'); await p.check('input[value=Enforce]');
  if (armor) await p.check('input[name=runtime][value=Block]');
  await p.check('input[name=network][value=Separate]');
  ok('changing a choice locks the later steps', await p.isDisabled('[data-do=step][data-i="4"]'));
  await next(); ok('"Block now" would block three apps', /3 apps would be blocked/.test(await text()), await text());
  await shot('4-preview');
  await p.click('[data-do=pick]:has-text("checkout-api")');
  ok('it sees that the storefront needs checkout', /checkout-api stays open to frontend\. storefront in frontend mentions it/.test(await text()), await text());
  await shot('4-preview-network');
  await p.click('[data-do=pick]:has-text("legacy-worker")');
  if (armor) {
    ok('the worker keeps its shell, with a reason', /Nobody opens a shell\s+Watching\s+Its own definition uses sh/.test(await text()), await text());
    await p.click('[data-do=pick]:has-text("storefront")');
    ok('the storefront loses its shell', /Nobody opens a shell\s+Enforced/.test(await text()), await text());
    await shot('4-preview-running');
    await p.click('[data-do=pick]:has-text("analytics-job")');
    ok('it admits that nothing can protect the job', /pods have no labels/.test(await text()), await text());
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
  const rules = kc('get validatingpolicies -o name').split('\n').filter(n => !n.endsWith('-debug')), locks = kc('get validatingadmissionpolicybindings -o name').split('\n').filter(n => n.includes('diamondkube-') && !n.endsWith('-debug'));
  ok('Kyverno has 7 rules', rules.length === 7, rules.join(' '));
  ok('Kubernetes itself follows them too', locks.length === 7, locks.join(' '));
  // Four for each app, except the job, whose pods have no labels
  // Tetragon has two for each namespace, and one more where a shell is only watched
  if (armor) ok(keeper + ' has its policies', limits() === (keeper === 'Tetragon' ? 8 : 12), String(limits()));
  // One network limit and one cloud rule for each namespace, plus two exceptions
  // Istio's ambient mode needs one more in each, for health checks
  const nets = (kc('get networkpolicies -A -o name') + (cilium() ? '\n' + kc('get ciliumnetworkpolicies -A -o name') : '')).split('\n').filter(n => !n.includes('allow-health-checks'));
  ok('there are 10 network policies', nets.length === 10, kc('get networkpolicies -A'));
  const bad = kc('run bad --image=nginx --privileged -n frontend');
  ok('kubectl can’t start a privileged pod', /diamondkube-(no-|fixed-|read-)/.test(bad), bad);
  kc('delete pod legacy-worker-0 -n batch'); await p.waitForTimeout(3000);
  const replicas = kc('get statefulset legacy-worker -n batch -o jsonpath={.status.replicas}');
  ok('a blocked app fails to restart, as the preview warned', replicas === '' || replicas === '0', replicas);

  await next(); await p.click('[data-do=prove]'); await idle();
  const tried = await p.evaluate(() => state.proof);
  ok('all 7 unsafe pods are blocked', tried.filter(x => !x.name.startsWith('Misuse')).length === 7 && tried.every(x => x.outcome === 'blocked'), JSON.stringify(tried));
  ok('no test pod was left behind', !kc('get pods -A').includes('diamondkube-test'));
  if (armor) {
    await p.click('[data-do=proveRuntime]'); await idle();
    const open = () => p.evaluate(() => state.runtimeProof.filter(x => !['blocked', 'absent', 'not-tested'].includes(x.outcome)));
    ok('attacks inside running apps are blocked', !(await open()).length, JSON.stringify(await open()));
    ok('including a shell in the storefront', await p.evaluate(() => state.runtimeProof.some(x => x.app === 'storefront' && x.rule === 'no-shell' && x.outcome === 'blocked')), await text());
    ok('nothing was left in /tmp', kc('exec -n frontend deployment/storefront -- ls /tmp') === '', kc('exec -n frontend deployment/storefront -- ls /tmp'));
  } else ok('it says that running apps weren’t tested', /Protection for running apps is off/.test(await text()));
  await p.click('[data-do=proveNetwork]'); await p.waitForFunction(() => !state.busy, null, { timeout: 200000 });
  const net = await p.evaluate(() => ({ error: state.error, proofs: state.networkProof }));
  const found = (ns, rule) => net.proofs?.find(x => x.namespace === ns && x.rule === rule)?.outcome;
  ok('strangers can’t reach checkout', found('payments', 'separate') === 'blocked', JSON.stringify(net));
  ok('no connection test failed', net.proofs?.every(x => ['blocked', 'absent', 'not-tested'].includes(x.outcome)), JSON.stringify(net));
  console.log('      cloud credentials address: ' + found('payments', 'cloud'));
  const wget = kc('exec -n frontend deployment/storefront -- nc -z -w 3 checkout-api.payments 8080');
  ok('the storefront still reaches checkout', !wget.startsWith('FAILED'), wget);
  ok('no test pod or namespace is left', !/diamondkube-test-\S+ +Active/.test(kc('get namespaces')) && !kc('get pods -A --field-selector=metadata.namespace!=kube-system -o name').includes('diamondkube-test'), kc('get namespaces,pods -A'));
  await shot('6-prove');
  await next(); ok('the report counts real results', /[1-9]\d* of [1-9]/.test(await text()), await text());
  // The download needs no saving first, and holds the same as the folder that the program writes.
  const down = path.join(shots, 'diamondkube-download'); fs.rmSync(down, { recursive: true, force: true });
  const [zip] = await Promise.all([p.waitForEvent('download'), p.click('[data-do=exportZip]')]); await idle();
  await zip.saveAs(down + '.zip'); const unpacked = spawnSync('unzip', ['-q', down + '.zip', '-d', down], { encoding: 'utf8' });
  const got = path.join(down, 'diamondkube-infra'), saw = spawnSync(program, ['check', '-file', path.join(got, 'diamondkube.yaml')], { encoding: 'utf8' });
  ok('everything can be downloaded, and the check reads it', !fs.existsSync(file) && unpacked.status === 0 && saw.status === 0 && /Still protected/.test(saw.stdout), unpacked.stderr + saw.stdout + saw.stderr);
  await p.click('[data-do=keep]'); await idle();
  ok('the setup is saved', (await text()).includes('Saved to ' + file) && fs.existsSync(file), await text());
  await p.click('[data-do=export]'); await idle();
  const infra = path.join(path.dirname(file), 'diamondkube-infra');
  ok('it shows the files before it writes any', /policies\/network\/payments\/.*New/s.test(await text()) && !fs.existsSync(infra), await text());
  await p.click('[data-do=exportNow]'); await idle();
  ok('everything is exported', (await text()).includes('Written to ' + infra) && fs.existsSync(path.join(infra, 'kustomization.yaml')), await text());
  const differ = spawnSync('diff', ['-r', got, infra], { encoding: 'utf8' });
  ok('the download is the same as the folder', differ.status === 0, differ.stdout + differ.stderr);
  const rebuilt = kc(`apply -k ${infra}`);
  ok('kubectl accepts the exported folder', /diamondkube-/.test(rebuilt), rebuilt);
  // The same as a pull request: seen first, and then on a branch of its own.
  await p.click('[data-do=proposeOpen][data-what=setup]');
  await p.fill('#propose [name=repository]', REPO); await p.fill('#propose [name=folder]', 'clusters/shop'); await p.press('#propose [name=folder]', 'Enter'); await idle();
  ok('it shows what a pull request would change', /\+kind: ValidatingPolicy/.test(await difference()) && !git('branch').includes('diamondkube'), await text());
  await p.click('[data-do=proposePush]'); await idle();
  const setup = git('branch', '--list', 'diamondkube/setup-*', '--format=%(refname:short)').trim(), tree = path.join(shots, 'git/setup');
  ok('the setup is on a branch', !!setup && (await text()).includes(setup), await text());
  git('worktree', 'add', '-q', tree, setup);
  const same = spawnSync('diff', ['-r', infra, path.join(tree, 'clusters/shop')], { encoding: 'utf8' });
  const byCommand = spawnSync(program, ['export', '-file', file, '-propose', REPO, 'clusters/shop'], { encoding: 'utf8' });
  ok('the command proposes the same', byCommand.status === 0 && byCommand.stdout.includes(setup), byCommand.stdout + byCommand.stderr);
  ok('it’s the same as the folder', same.status === 0, same.stdout + same.stderr);
  await shot('7-finish');
  const check = (...args) => { const r = spawnSync(program, ['check', '-file', file, ...args], { encoding: 'utf8' }); return { code: r.status, out: r.stdout + r.stderr }; };
  let c = check();
  ok('the check agrees that it’s still protected', c.code === 0 && /Still protected/.test(c.out) && !/may need something you block/.test(c.out), c.out);
  kc('delete networkpolicy -n payments diamondkube-same-namespace-only');
  c = check();
  ok('the check notices a deleted policy', c.code === 1 && /payments: other namespaces can't connect\n +The policy diamondkube-same-namespace-only is missing/.test(c.out), c.out);
  c = check('-restore');
  ok('and puts it back', c.code === 0 && /Put back diamondkube-same-namespace-only/.test(c.out) && !kc('get networkpolicy -n payments diamondkube-same-namespace-only').startsWith('FAILED'), c.out);
  c = spawnSync(program, ['check', '-file', file + '.gone'], { encoding: 'utf8' });
  ok('without a file, it says it couldn’t check', c.status === 2, c.stderr);

  await p.click('#yaml-button');
  const yaml = path.join(shots, 'policies.yaml');
  fs.writeFileSync(yaml, await p.innerText('#yaml-text'));
  await p.keyboard.press('Escape');
  await p.click('[data-do=step][data-i="5"]'); await p.click('[data-do=undo]'); await idle();
  ok('Undo removes every policy', noPolicies() && kc('get networkpolicies -A -o name') === '' && (!cilium() || kc('get ciliumnetworkpolicies,ciliumclusterwidenetworkpolicies -A -o name') === '') && (!armor || limits() === 0), await text());
  const dry = kc(`apply --dry-run=server -f ${yaml}`);
  ok('the exported YAML is accepted by the cluster', !dry.startsWith('FAILED'), dry);
  // Kubernetes waits longer after each refused start, so this can take a while
  let back = '';
  for (let i = 0; i < 90 && back !== '1'; i++) { back = kc('get statefulset legacy-worker -n batch -o jsonpath={.status.readyReplicas}'); await p.waitForTimeout(2000); }
  ok('the blocked app comes back after Undo', back === '1', back);

  if (process.env.DIAMONDKUBE_TEST_REGISTRY) await signing(p, { text, idle, next, shot });

  await fixes(p, { text, idle, next, shot, difference });
  await denying(p, { text, idle, next, shot, file });
  await trying(p, { text, idle, next, shot });
  await identifying(p, { text, idle, next, shot });
  await excepting(p, { text, idle, next, shot });

  const again = await browser.newPage();
  await again.goto(url); await again.waitForFunction(() => state.diamond && !state.busy);
  await again.click('.btn-main[data-do=step]'); await again.waitForFunction(() => state.overview && !state.busy);
  ok('coming back starts from the saved answers', /starts with your answers from/.test(await again.innerText('#content')) && await again.evaluate(() => state.choices.strictness === 'Enforce' && state.choices.network === 'Separate'), await again.innerText('#content'));
  await again.close();

  const phone = await browser.newPage({ viewport: { width: 390, height: 800 } });
  await phone.goto(url); await phone.waitForFunction(() => state.diamond && !state.busy);
  ok('the home screen fits a phone', await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await phone.click('.btn-main[data-do=step]'); await phone.waitForFunction(() => state.overview && !state.busy);
  for (const n of [1, 2, 3, 4]) {
    ok(`step ${n} fits a phone`, await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (n < 4) { await phone.click('#next'); await phone.waitForFunction(() => !state.busy); }
  }
  ok('nothing was loaded from the internet', !outside.length, outside.join('\n'));
  const typo = cilium() ? errors.findIndex(e => e.includes('status of 400')) : -1; // the name we got wrong on purpose
  if (typo >= 0) errors.splice(typo, 1);
  ok('the browser reported no errors', !errors.length, errors.join('\n'));
  await browser.close();
  console.log(failed ? `\n${failed} checks failed` : '\nEvery check passed');
  process.exit(failed ? 1 : 0);
}
// Needs a registry filled by demo/sign.sh, and the folder with its keys. No image is started.
// The wizard writes patches. We run the commands it shows, and the apps must come up fixed.
const cilium = () => !kc('get ciliumnetworkpolicies -A').startsWith('FAILED');

// With Cilium, single websites can be allowed by name.
async function naming(p, { text, idle, shot }) {
  const sites = () => p.evaluate(() => state.plan.network.find(n => n.namespace === 'payments').byName || []);
  await p.click('[data-do=site][data-site="api.stripe.com"]'); await idle();
  ok('a website from the settings can be allowed by name', (await sites()).join() === 'api.stripe.com' && !/Its settings mention api\.stripe\.com/.test(await text()), await text());
  await p.fill('input[name=site][data-ns=payments]', 'https://DB.example.com:5432/x'); await p.press('input[name=site][data-ns=payments]', 'Enter'); await idle();
  ok('so can another one, with its own port', (await sites()).join() === 'api.stripe.com,db.example.com:5432', await text());
  ok('Cilium holds one rule for the whole cluster', /Cilium also holds one rule for the whole cluster/.test(await text()), await text());
  await shot('8-websites');
  await p.fill('input[name=site][data-ns=payments]', '*.com'); await p.click('[data-do=addSite][data-ns=payments]'); await idle();
  ok('all of .com is refused, and the rest stays', /isn't a website's name/.test(await text()) && (await sites()).length === 2, await text());
  await p.click('[data-do=site][data-site="db.example.com:5432"]'); await idle();
  ok('a website can be taken off again', (await sites()).join() === 'api.stripe.com', await text());
}

// Every app namespace refuses everything by default, all at once.
async function denying(p, { text, idle, next, shot, file }) {
  console.log('Deny by default');
  kc('create configmap payment-settings -n payments --from-literal=url=https://api.stripe.com/v1');
  await p.click('[data-do=step][data-i="1"]'); await idle();
  await p.click('[data-do=step][data-i="3"]');
  await p.check('input[value=Progressive]'); await p.check('input[name=network][value=Deny]');
  await next();
  ok('every app namespace gets the rules', await p.evaluate(() => state.plan.network.every(n => n.deny && n.separate)), await text());
  ok('it doesn’t count the one with an app on its node’s network', await p.evaluate(() => document.body.innerText.includes(`Connections: ${state.plan.network.length - 1} of ${state.plan.network.length} app namespaces would refuse everything`)), await text());
  ok('the cluster’s own namespaces are left alone', await p.evaluate(() => !state.plan.network.some(n => ['kube-system', 'kyverno', 'kubearmor'].includes(n.namespace))));
  await p.click('summary:has-text("payments")');
  ok('it saw a website in the settings', /Its settings mention api\.stripe\.com/.test(await text()), await text());
  await shot('8-connections');
  if (cilium()) await naming(p, { text, idle, shot });
  await p.click('[data-do=outside][data-ns=payments]'); await idle();
  ok('one namespace can be opened to the outside', await p.evaluate(() => state.plan.network.find(n => n.namespace === 'payments').outside) && /Don’t allow connections outside/.test(await text()), await text());
  await p.click('[data-do=outside][data-ns=payments]'); await idle();
  await next(); await p.click('[data-do=apply]'); await p.waitForFunction(() => !state.busy, null, { timeout: 200000 });
  ok('it watched the apps, and they still work', /Every app that was running still is/.test(await text()), await text());
  if (cilium()) ok('Cilium has the website and one rule for the whole cluster', kc('get ciliumnetworkpolicy -n payments diamondkube-allow-sites -o yaml').includes('matchName: api.stripe.com') && kc('get ciliumclusterwidenetworkpolicies').includes('diamondkube-refuse-out'), kc('get ciliumnetworkpolicies,ciliumclusterwidenetworkpolicies -A'));
  const byName = kc('exec -n frontend deployment/storefront -- nc -z -w 3 checkout-api.payments 8080');
  ok('the storefront still finds checkout by name', !byName.startsWith('FAILED'), byName);
  await next(); await p.click('[data-do=proveNetwork]'); await p.waitForFunction(() => !state.busy, null, { timeout: 200000 });
  const net = await p.evaluate(() => ({ error: state.error, proofs: state.networkProof }));
  const found = (ns, rule) => net.proofs?.find(x => x.namespace === ns && x.rule === rule)?.outcome;
  ok('data can’t leave payments', found('payments', 'out') === 'blocked', JSON.stringify(net));
  ok('a new namespace starts closed', found('a new namespace', 'new') === 'blocked', JSON.stringify(net));
  ok('no connection test failed', net.proofs?.every(x => ['blocked', 'absent', 'not-tested'].includes(x.outcome)), JSON.stringify(net));
  await p.click('h1 [data-do=home]'); await idle(); await p.click('li [data-do=facet][data-i=network]');
  ok('the diamond names the one app that no rule can limit', /No network rule applies to analytics-job/.test(await text()) && !/Apps can connect to anything/.test(await text()), await text());
  const past = path.join(path.dirname(file), 'diamondkube-history.json');
  ok('it shows that saving the setup helped, and keeps that next to it', /▲\s*Watching: /.test(await p.innerText('#history')) && fs.existsSync(past) && JSON.parse(fs.readFileSync(past, 'utf8')).changes.some(x => x.facet === 'watching' && x.to > x.from && x.from >= 0), await p.innerText('#history'));
  await shot('9-home-denied');
  await p.click('.btn-main[data-do=step]'); await idle(); await p.click('[data-do=step][data-i="5"]');
  await p.click('[data-do=undo]'); await idle();
  ok('Undo opens everything again', !kc('get networkpolicy -A').includes('diamondkube-deny-all'), kc('get networkpolicy -A'));
  kc('delete configmap payment-settings -n payments');
}

async function fixes(p, { text, idle, next, shot, difference }) {
  console.log('Fixes');
  await p.click('[data-do=step][data-i="1"]'); await idle();
  await p.click('[data-do=step][data-i="3"]');
  await p.check('input[name=profile][value=Production]'); await p.check('input[value=Enforce]');
  await p.check('input[name=runtime][value=Off]', { force: true });
  // Agent Sandbox isn't here, so the page only plays that it is.
  const agents = (on, classes) => p.evaluate(([on, classes]) => { state.overview.agents = on; state.overview.sandboxes = classes; render(); return document.querySelector('#content').innerText; }, [on, classes]);
  ok('it only asks about code from agents if that runs here', !/code from AI agents/.test(await agents(false, [])) && /gVisor or Kata/.test(await agents(true, [])) && await p.isDisabled('input[name=sandboxes][value=On]'));
  await agents(true, ['gvisor']); await p.check('input[name=sandboxes][value=On]');
  ok('you can keep that code in a sandbox', await p.evaluate(() => state.choices.sandboxes.join() === 'gvisor') && /Only in a sandbox/.test(await p.innerText('#summary')) && /Answer (eight|nine|ten) questions/.test(await p.innerText('#content')), await p.innerText('#content'));
  await p.check('input[name=sandboxes][value=Off]'); await agents(false, []);
  await p.check('input[name=network][value=Off]'); await p.check('input[name=images][value=Off]');
  await next();
  await p.click('[data-do=fixes]'); await idle();
  ok('it solves two of the three weak apps', /would solve 2 of 3 weak apps/.test(await text()), await text());
  await p.click('[data-do=pick]:has-text("analytics-job")');
  ok('it leaves the node’s files to a person', /Left for you\s+It reads the node's \/proc/.test(await text()), await text());
  await p.click('[data-do=pick]:has-text("checkout-api")');
  ok('it saw where checkout-api writes', /It can still write to \/tmp\. We found nothing else/.test(await text()), await text());
  ok('the cluster accepts the patches', await p.evaluate(() => state.fixes.every(f => f.accepted === 'yes')), JSON.stringify(await p.evaluate(() => state.fixes)));
  await shot('9-fixes');
  // The nightly job doesn't run now, and nobody can look inside one that has finished.
  await p.click('[data-do=runsWait]'); await idle();
  const jobs = await p.innerText('#runs');
  ok('it waits for the next run of a job', /Waiting for your jobs/.test(jobs) && /analytics-job/.test(jobs) && /0 3 \* \* \*/.test(jobs), jobs);
  await p.click('#runs summary');
  ok('it says how to start one now, and doesn’t do it', /kubectl create job -n data-eng --from=cronjob\/analytics-job/.test(await p.innerText('#runs pre')));
  await p.locator('#runs').screenshot({ path: `${shots}/9-runs.png` });
  await p.click('[data-do=runsStop]'); await idle();
  ok('you can stop waiting', await p.isVisible('[data-do=runsWait]'));
  await p.click('[data-do=proposeOpen][data-what=fixes]'); await p.fill('#propose [name=repository]', REPO); await p.press('#propose [name=repository]', 'Enter'); await idle();
  ok('it shows which lines of your files would change', /readOnlyRootFilesystem: true/.test(await difference()) && /analytics-job/.test(await p.evaluate(() => JSON.stringify(state.fixes))), await text());
  await p.locator('#propose').screenshot({ path: `${shots}/9-propose.png` });
  await p.click('[data-do=proposePush]'); await idle();
  const branch = git('branch', '--list', 'diamondkube/fixes-*', '--format=%(refname:short)').trim(), stat = branch && git('diff', '--numstat', 'main', branch).trim().split(/\s+/);
  ok('the fixes are on a branch, in the file of the apps', stat && stat[2] === 'apps/shop.yaml' && stat.length === 3 && +stat[1] < 8, String(stat));
  await p.click('[data-do=saveFixes]'); await idle();
  await shot('9-fixes-saved');
  for (const line of (await p.innerText('#fix-commands')).split('\n')) {
    const [program, ...args] = line.trim().split(' ');
    const r = spawnSync(program === 'kubectl' ? kubectl : 'false', args, { cwd: shots, encoding: 'utf8' });
    ok(line, r.status === 0, r.stderr);
  }
  const up = ['-n payments deployment/checkout-api', '-n batch statefulset/legacy-worker'].map(w => kc(`rollout status ${w} --timeout=60s`));
  ok('both fixed apps run', !up.some(s => s.startsWith('FAILED')), up.join());
  await p.click('[data-do=retest]'); await idle();
  ok('only the app that needs a person is still weak', await p.evaluate(() => state.plan.results.filter(r => r.findings.length).map(r => r.name).join()) === 'analytics-job', await text());
  // Weak again, and then what a merged pull request would do.
  kc(`replace -f ${path.join(root, 'demo/shop.yaml')}`);
  const merged = path.join(shots, 'git/shop.yaml'); fs.writeFileSync(merged, git('show', branch + ':apps/shop.yaml'));
  const put = kc(`replace -f ${merged}`); await p.evaluate(() => ACTIONS.retest()); await idle();
  ok('merging the pull request fixes the apps too', await p.evaluate(() => state.plan.results.filter(r => r.findings.length).map(r => r.name).join()) === 'analytics-job', put + await text());
  kc(`replace -f ${path.join(root, 'demo/shop.yaml')}`); // back to weak, for the next run
}

// Calico can try network rules out. Without it, the wizard doesn't offer that.
async function trying(p, { text, idle, next, shot }) {
  console.log('Trying the network limits out');
  await p.click('[data-do=step][data-i="1"]'); await idle();
  await p.click('[data-do=step][data-i="3"]'); await p.check('input[name=network][value=Deny]');
  await next();
  const calico = !kc('get globalnetworkpolicies.projectcalico.org').startsWith('FAILED');
  console.log('      Calico: ' + calico);
  ok('it offers a trial only with Calico', await p.isVisible('[data-do=trial]') === calico, await text());
  if (!calico) return;
  ok('Calico holds one rule for the whole cluster', await p.evaluate(() => state.plan.global) && /one rule for the whole cluster/.test(await text()), await text());
  await p.click('[data-do=trial]'); await idle();
  ok('it says how to see what would be refused', (/port-forward -n calico-system service\/whisker (\d+):\1/.test(await text()) || /Whisker, is off here/.test(await text())) && !/apply to apps that are already running/.test(await text()), await text());
  await shot('11-trial');
  await next(); await p.click('[data-do=apply]'); await idle();
  ok('the trial is on, and refuses nothing', /They refuse nothing/.test(await text()) && !kc('get networkpolicies -A').includes('diamondkube-') && kc('get stagedglobalnetworkpolicies.projectcalico.org').includes('diamondkube-refuse-out'), await text());
  await next();
  ok('step 6 doesn’t claim to test it', /only being tried out/.test(await text()) && !await p.isVisible('[data-do=proveNetwork]'), await text());
  await p.click('[data-do=step][data-i="5"]'); await p.click('[data-do=undo]'); await idle();
  ok('Undo ends the trial', !kc('get stagedglobalnetworkpolicies.projectcalico.org').includes('diamondkube'));
  await p.evaluate(() => { state.choices.trial = false; });
}

// With Istio, services can be made to prove who they are.
async function identifying(p, { text, idle, next, shot }) {
  console.log('Service identity');
  // Resetting the shop took its labels off, and with them the mesh. In ambient mode, running pods can join.
  if (!kc('get daemonset ztunnel -n istio-system').startsWith('FAILED')) {
    for (const n of ['payments', 'frontend', 'batch']) kc(`label namespace ${n} istio.io/dataplane-mode=ambient`);
    await p.waitForTimeout(5000);
  }
  await p.click('[data-do=step][data-i="1"]'); await idle();
  await p.click('[data-do=step][data-i="3"]');
  const istio = !kc('get service istiod -n istio-system').startsWith('FAILED');
  console.log('      Istio: ' + istio);
  ok('it asks about identity only with Istio', await p.isVisible('input[name=mesh][value=Limit]') === istio, await text());
  if (!istio) return;
  await p.check('input[name=network][value=Off]'); await p.check('input[name=mesh][value=Limit]');
  await next();
  const space = n => p.evaluate(n => state.plan.mesh.find(x => x.namespace === n), n);
  ok('only the storefront may call checkout', JSON.stringify((await space('payments')).open.map(o => [o.service, o.from])) === '[["checkout-api",["frontend"]]]', JSON.stringify(await space('payments')));
  ok('the way in from outside stays open', (await space('frontend')).plain.length === 1, JSON.stringify(await space('frontend')));
  ok('a namespace outside the mesh is left alone, with the command to add it', !(await space('data-eng')).encrypt && /kubectl label namespace data-eng/.test(await p.textContent('#content')), await text());
  for (const n of ['payments', 'frontend', 'data-eng']) await p.click(`summary:has-text("${n}")`);
  await shot('12-identity');
  await next(); await p.click('[data-do=apply]'); await p.waitForFunction(() => !state.busy, null, { timeout: 200000 });
  ok('Istio’s rules are on, and the apps still work', /So are Istio’s rules/.test(await text()) && /Every app that was running still is/.test(await text()), await text());
  await next(); await p.click('[data-do=proveNetwork]'); await p.waitForFunction(() => !state.busy, null, { timeout: 200000 });
  const mesh = await p.evaluate(() => ({ error: state.error, proofs: state.networkProof }));
  ok('calls without encryption or permission get no answer', mesh.proofs?.length === 6 && mesh.proofs.every(x => x.outcome === 'blocked'), JSON.stringify(mesh));
  await shot('12-identity-proof');
  await p.click('h1 [data-do=home]'); await idle(); await p.click('li [data-do=facet][data-i=identity]');
  ok('the diamond says what’s missing', /Not fully in the mesh: data-eng/.test(await text()), await text());
  await shot('12-identity-home');
  await p.click('h1 [data-do=home]'); await p.click('.btn-main[data-do=step]'); await idle(); await p.click('[data-do=step][data-i="5"]');
  await p.click('[data-do=undo]'); await idle();
  ok('Undo takes Istio’s rules away', kc('get authorizationpolicies.security.istio.io,peerauthentications.security.istio.io -A -o name') === '');
  await p.evaluate(() => { state.choices.mesh = 'Off'; });
}

// A tool that needs its node, and an app that a person makes an exception for.
async function excepting(p, { text, idle, next, shot }) {
  console.log('Exceptions');
  const at = path.join(fs.mkdtempSync(path.join(require('os').tmpdir(), 'dk-')), 'longhorn.json');
  const meta = { name: 'longhorn-manager', namespace: 'longhorn-system' };
  // As Longhorn starts it, but with no pods: this only asks what the rules would do.
  fs.writeFileSync(at, JSON.stringify({ apiVersion: 'v1', kind: 'List', items: [
    { apiVersion: 'v1', kind: 'Namespace', metadata: { name: meta.namespace } },
    { apiVersion: 'v1', kind: 'ServiceAccount', metadata: { name: 'longhorn-service-account', namespace: meta.namespace } },
    { apiVersion: 'apps/v1', kind: 'Deployment', metadata: meta, spec: { replicas: 0, selector: { matchLabels: { app: meta.name } }, template: { metadata: { labels: { app: meta.name } }, spec: {
      serviceAccountName: 'longhorn-service-account', volumes: [{ name: 'dev', hostPath: { path: '/dev/' } }],
      containers: [{ name: meta.name, image: 'docker.io/longhornio/longhorn-manager:v1.13.1', securityContext: { privileged: true }, volumeMounts: [{ name: 'dev', mountPath: '/host/dev/' }] }] } } } }] }));
  kc(`apply -f ${at}`);
  await p.click('[data-do=step][data-i="1"]'); await idle();
  await p.click('[data-do=step][data-i="3"]');
  await p.check('input[name=profile][value=Production]'); await p.check('input[value=Enforce]'); await p.check('input[name=network][value=Off]');
  await next();
  const blocked = name => p.evaluate(n => state.plan.results.find(r => r.name === n).blocked, name);
  ok('Longhorn gets its exception by itself', !await blocked('longhorn-manager') && await p.evaluate(() => state.plan.exceptions.filter(x => x.tool === 'Longhorn').length) === 1, await text());
  await p.click('summary:has-text("Longhorn")');
  ok('it says why, and for which images', /manages the disks of your nodes/.test(await text()) && /docker\.io\/longhornio\/…/.test(await text()) && !/node’s network or processes/.test(await p.innerText('details[open]')), await text());
  await p.click('details[open] [data-do=refuse]'); await idle();
  ok('you can refuse it', await blocked('longhorn-manager') && /You refused the exception for Longhorn/.test(await text()), await text());
  await p.click('[data-do=unrefuse]'); await idle();
  await p.click('[data-do=pick]:has-text("analytics-job")');
  await p.click('[data-do=ask][data-ns$="/no-host-access"]'); await p.click('[data-do=except]');
  ok('an exception needs a reason', /at least 10 characters/.test(await text()), await text());
  await p.fill('[name=exceptionWhy]', 'It measures the load of the node itself.'); await p.selectOption('[name=exceptionDays]', '30');
  await shot('10-exception-form');
  await p.click('[data-do=except]'); await idle();
  ok('your own exception counts', await p.evaluate(() => state.plan.results.find(r => r.name === 'analytics-job').allowed.length === 1) && await p.evaluate(() => state.plan.exceptions.some(x => !x.tool)) && /Until 20\d\d-/.test(await text()), await text());
  await p.click('summary:has-text("Longhorn")');
  await shot('10-exceptions');
  await next(); await p.click('[data-do=apply]'); await p.waitForFunction(() => !state.busy, null, { timeout: 200000 });
  await next(); await p.click('[data-do=prove]'); await idle();
  const misuse = await p.evaluate(() => state.proof.filter(x => x.name.startsWith('Misuse')));
  ok('nobody else can use the exceptions', misuse.length === await p.evaluate(() => state.plan.exceptions.length) && misuse.every(x => x.outcome === 'blocked'), JSON.stringify(misuse));
  await shot('10-misuse');
  await p.click('[data-do=step][data-i="5"]'); await p.click('[data-do=undo]'); await idle();
  ok('Undo removes them', noPolicies(), kc('get validatingpolicies'));
  await p.evaluate(() => { state.choices.exceptions = []; });
  kc('delete namespace longhorn-system');
}

async function signing(p, { text, idle, next, shot }) {
  const registry = process.env.DIAMONDKUBE_TEST_REGISTRY, keys = process.env.DIAMONDKUBE_TEST_KEYS;
  console.log('Image signatures');
  kc('create namespace orders');
  for (const n of ['signed', 'unsigned', 'moved', 'built']) kc(`create deployment orders-${n} --image=${registry}/shop/${n}:1.0 -n orders --replicas=0`);
  await p.click('[data-do=step][data-i="1"]'); await idle();
  await p.click('[data-do=step][data-i="3"]');
  await p.check('input[name=profile][value=Dev]'); await p.check('input[name=network][value=Off]');
  await p.check('input[name=runtime][value=Off]', { force: true });
  await p.check('input[name=images][value=Signed]');
  await p.click('#next'); ok('it asks which images are yours', /tick at least one place/.test(await text()), await text());
  await p.check('input[name=images][value=Known]');
  await p.check(`input[name=signedPlaces][value="${registry}/shop/"]`);
  await p.click('#next'); ok('it asks for the key', /Paste your public key/.test(await text()), await text());
  await p.fill('textarea[name=signKey]', '-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----'); await p.click('#next');
  ok('it refuses a private key', /removed it\. It never left this page/.test(await text()) && await p.inputValue('textarea[name=signKey]') === '', await text());
  await p.fill('textarea[name=signKey]', fs.readFileSync(path.join(keys, 'you.pub'), 'utf8'));
  await shot('8-signing');
  await next();
  await p.click('[data-do=pick]:has-text("orders-moved")');
  ok('it finds the image that was replaced after signing', /shop\/moved:1\.0 has no signature/.test(await text()), await text());
  await shot('8-signing-preview');
  const blocked = await p.evaluate(() => state.plan.results.filter(r => r.findings.some(f => f.rule.endsWith('-images'))).map(r => r.name).join());
  ok('only the two images without a signature would be refused', blocked === 'orders-moved,orders-unsigned', blocked);
  await p.click('[data-do=step][data-i="3"]');
  await p.check('input[name=proofs][value=Build]'); await p.check('input[name=proofs][value=Contents]');
  await next();
  const bare = await p.evaluate(() => state.plan.results.filter(r => r.findings.some(f => f.rule.endsWith('-images'))).map(r => r.name).join());
  ok('a signature alone isn’t a proof', bare === 'orders-moved,orders-signed,orders-unsigned', bare);
  ok('it shows what an image says about itself', /Built from acme\/shop, branch main at commit 0123456, by release\.yml/.test(await text()) && /Lists 2 parts \(CycloneDX\)/.test(await text()), await text());
  await shot('8-signing-proofs');
  await next(); await p.click('[data-do=apply]'); await idle();
  ok('the image rules are on', /Your rules are on/.test(await text()), await text());
  await next(); await p.click('[data-do=prove]'); await idle();
  const proof = await p.evaluate(() => state.proof.map(x => x.rule + ' ' + x.outcome).join());
  ok('an unsigned image and an unknown place are blocked', /known-images blocked/.test(proof) && /signed-images blocked/.test(proof), proof);
  await shot('8-signing-prove');
  const bad = kc('create deployment bad --image=evil.example.com/app:1 -n orders');
  ok('kubectl can’t use an image from elsewhere', /diamondkube-known-images/.test(bad), bad);
  await p.click('[data-do=step][data-i="5"]'); await p.click('[data-do=undo]'); await idle();
  ok('Undo removes the image rules too', noPolicies(), kc('get validatingpolicies,imagevalidatingpolicies'));
  kc('delete namespace orders --wait=false');
}
main().catch(e => { console.error(e); process.exit(1); });
