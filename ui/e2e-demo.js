// Walks through the browser demo, as a visitor would. It needs no cluster: the page has its own.
// usage: node e2e-demo.js FOLDER, with what cmd/demo/build.sh wrote. Or an address, to test the published one.
const { chromium } = require('playwright-core');
const { spawnSync } = require('child_process');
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
  const next = async () => { await p.click('#next'); await idle(); const all = p.locator('[data-do=part][data-i=all]'); if (await all.count()) await all.click(); };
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

  await p.click('h1 [data-do=home]'); await idle(); await p.click('[data-do=asks]'); await idle(); await p.click('nav [data-do=asks][data-i=paths]'); await idle();
  ok('it draws how an attack would go on', await p.locator('svg [data-do=pathPick]').count() > 2 && /step by step/i.test(await text()), await text());
  await shot('0-paths');
  await p.click('h1 [data-do=home]'); await idle(); await p.click('.btn-main[data-do=step]'); await idle();
  ok('it finds the apps', /We found 10 apps/.test(await text()), await text());
  await next(); ok('Kyverno and KubeArmor are ready', /Kyverno\s+Ready/.test(await text()) && /can block on every node/.test(await text()), await text());
  await next(); await p.check('input[name=runtime][value=Block]'); await p.check('input[name=network][value=Deny]');
  await p.check('input[name=scanFirst][value=On]'); await shot('3-choose');
  // Who signs, from which branch, and what else the images must prove
  await p.check('input[name=images][value=Known]'); await p.check('input[name=signedPlaces] >> nth=0');
  await p.click('#next'); ok('it asks for the key', /Paste your public key/.test(await text()), await text());
  await p.check('input[name=signer][value=notary]'); await p.fill('textarea[name=signCert]', '-----BEGIN PRIVATE KEY-----'); await p.click('#next');
  ok('it never keeps a private key', /removed it\. It never left this page/.test(await text()) && await p.inputValue('textarea[name=signCert]') === '' && !await p.locator('input[name=proofs]').count(), await text());
  await p.check('input[name=signer][value=github]'); await p.fill('input[name=signGitHub]', 'acme'); await p.check('input[name=from][value=branch]'); await p.fill('input[name=branch]', '');
  await p.click('#next'); ok('it asks for the branch', /Name the branch/.test(await text()), await text());
  await p.fill('input[name=branch]', 'main'); await p.check('input[name=proofs][value=Build]'); await p.check('input[name=proofs][value=Contents]');
  ok('it asks for all of that', await p.evaluate(() => { const a = answers(); return a.signFrom === 'refs/heads/main' && a.signGitHub === 'acme' && !a.signKey && !a.signCert && a.proofs.join() === 'Build,Contents'; }), await p.evaluate(() => JSON.stringify(answers())));
  await p.locator('input[name=signedPlaces] >> nth=0').locator('xpath=ancestor::div[contains(@class,"panel")]').first().screenshot({ path: `${shots}/demo-signers.png`, style: 'header{visibility:hidden}' }); // the picture in docs/signatures.md
  await p.uncheck('input[name=proofs][value=Build]'); await p.uncheck('input[name=proofs][value=Contents]'); await p.uncheck('input[name=signedPlaces] >> nth=0'); await p.check('input[name=images][value=Off]');
  await next(); ok('the preview blocks no app that runs now', /Nothing would be blocked/.test(await text()), await text());
  ok('new images would wait, and it says for what', /without it, new images don’t start at all/.test(await text()), await text());
  await click('fixes');
  const take = async what => { const [d] = await Promise.all([p.waitForEvent('download'), p.click(`[data-do=${what}]`)]); await idle(); return [d.suggestedFilename(), await d.path()]; };
  const names = file => { const z = fs.readFileSync(file); let at = z.readUInt32LE(z.length - 6), out = []; for (let n = z.readUInt16LE(z.length - 12); n--; at += 46 + z.readUInt16LE(at + 28) + z.readUInt16LE(at + 30) + z.readUInt16LE(at + 32)) out.push(z.toString('utf8', at + 46, at + 46 + z.readUInt16LE(at + 28))); return out; };
  const [fixesName, fixes] = await take('fixesZip');
  ok('you can download the fixes', fixesName === 'diamondkube-fixes.zip' && names(fixes).includes('diamondkube-fixes/README.md') && names(fixes).length > 3, names(fixes).join());
  await click('saveFixes');
  await p.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  await p.click('#fix-commands + [data-do=copy]'); await p.waitForFunction(() => document.getElementById('announce').textContent === 'Copied');
  ok('a command can be copied', /^kubectl patch /.test(await p.evaluate(() => navigator.clipboard.readText())));
  const part = async i => { await p.click(`[data-do=part][data-i=${i}]`); return text(); };
  ok('step 4 has a tab for each part', /WHILE IT RUNS/i.test(await part('apps')) && /Open a connection/.test(await part('links')) && !/WHILE IT RUNS/i.test(await text()) && /shop-db/.test(await part('infra')), await text());
  await p.click('[data-do=pieceFor]'); ok('and a database leads to its connections', await p.evaluate(() => state.part === 'links' && document.activeElement.name === 'link-from'));
  await part('all');
  ok('it writes the fixes', await p.evaluate(() => state.fixes.length) > 2 && !(await p.evaluate(() => state.error)), await p.evaluate(() => state.error));
  await shot('1-preview');
  await part('apps'); await shot('1-apps'); await part('all');
  await next(); ok('the warnings are next to the button', /Before you turn it on/.test(await text())); await shot('1-ready');
  const start = Date.now(); await click('apply');
  ok('the rules are on, and the apps still work', /Your rules are on/.test(await text()) && /Every app that was running still is/.test(await text()), await text());
  ok('waiting is short here', Date.now() - start < 25000, `${Date.now() - start} ms`);
  await next(); await click('prove'); await click('proveRuntime'); await click('proveNetwork');
  const proof = await p.evaluate(() => [state.proof, state.runtimeProof, state.networkProof].map(l => l.map(x => x.outcome)));
  ok('no attack gets through', proof.every(l => l.includes('blocked') && l.every(o => ['blocked', 'absent', 'not-tested'].includes(o))), JSON.stringify(proof));
  await shot('2-prove'); await p.screenshot({ path: `${shots}/demo-cover.png` }); // the picture in docs/demo.md
  await next(); const [infraName, infra] = await take('exportZip'), all = names(infra);
  ok('you can download the whole setup', infraName === 'diamondkube-infra.zip' && ['diamondkube.yaml', 'kustomization.yaml', 'diamondkube.lock', 'README.md'].every(n => all.includes('diamondkube-infra/' + n)) && all.some(n => n.includes('/fixes/')) && !all.some(n => n.includes('kubeconfig')), all.join('\n'));
  ok('it doesn’t offer to save on the pretend computer', !await p.isVisible('[data-do=keep]'));
  await shot('3-finish'); await p.locator('[data-do=exportZip]').locator('xpath=ancestor::div[contains(@class,"panel")]').screenshot({ path: `${shots}/demo-download.png` }); // the picture in docs/git.md
  await p.fill('[name=slack]', 'https://hooks.slack.com/services/x').catch(() => {});
  await p.evaluate(() => { state.alerts.slack = 'https://hooks.slack.com/services/x'; }); await click('watchTest');
  ok('it admits that it can’t send messages', /no connection to the outside/.test(await p.evaluate(() => state.error)), await p.evaluate(() => state.error));

  await p.click('h1 [data-do=home]'); await idle(); await shot('4-home');
  const level = id => p.evaluate(x => state.diamond.facets.find(f => f.id === x).level, id);
  const runIt = async () => { const b = p.locator('button', { hasText: 'Run it in the demo' }); await b.click(); await p.waitForFunction(() => /Done|Error/.test(document.querySelector('#content [role=status].font-mono')?.textContent)); return p.innerText('#content [role=status].font-mono'); };
  const look = async () => { await p.click('button:has-text("Look again")'); await idle(); };
  await p.click('li [data-do=facet][data-i=starting]');
  let said = await runIt();
  ok('a visitor can run the command that it shows', /12 policies, which only report/.test(said), said);
  await shot('5-run'); await look(); await p.click('li [data-do=facet][data-i=starting]'); said = await runIt(); await look();
  ok('Kyverno’s standard policies block now', /which block/.test(said) && await level('starting') > 0, said + '\n' + await text());
  await p.click('.btn-main[data-do=step]'); await idle(); await p.click('[data-do=step][data-i="3"]'); await idle(); await next();
  await click('fixes'); await click('saveFixes'); said = await runIt();
  ok('the fixes can be put to use', /cronjob\.batch\/analytics-job patched/.test(said) && !/Error/.test(said), said);
  await click('retest'); await p.click('h1 [data-do=home]'); await idle(); await shot('6-better');
  ok('the diamond got better', await level('network') > 0 && await level('running') > 0, await p.evaluate(() => state.diamond.facets.map(f => `${f.id} ${f.level} ${f.next?.text}`).join('\n')));
  ok('and it shows how it got there', /▲\s*Network: Not there yet → /.test(await p.innerText('#history')), await p.innerText('#history'));
  await p.locator('#history').screenshot({ path: `${shots}/demo-history.png` });
  await click('auditReport'); ok('the auditor’s report is there', await p.evaluate(() => state.report.report.standards.length) > 1);
  await p.click('.btn-main[data-do=step]'); await idle(); await p.click('[data-do=step][data-i="5"]'); await click('undo');
  ok('Undo takes everything away', /Undone/.test(await text()), await text());
  ok('nothing left the page', !outside.length, outside.join('\n'));
  await p.click('[data-do=step][data-i="1"]'); await idle();
  const setup = spawnSync('unzip', ['-p', infra, 'diamondkube-infra/diamondkube.yaml']).stdout;
  await p.reload(); await p.waitForFunction(() => state.diamond && !state.busy, null, { timeout: 120000 }); await p.click('.btn-main[data-do=step]'); await idle();
  // Three policies from before Kyverno's upgrade, which it doesn't run any more.
  await next(); const old = () => p.innerText('#retired');
  ok('it finds old policies that do nothing', /don’t do anything any more/.test(await old()) && /We rewrote 3 rules of yours, and 1 needs your own hand/.test(await old()) && /doesn't run any more/.test(await text()), await text());
  ok('it tried the new ones on your apps', /It would report .*legacy-worker/.test(await old()) && /All of them follow it/.test(await old()) && /MutatingPolicy/.test(await old()), await old());
  await p.locator('#retired summary').nth(1).click(); await p.locator('#retired').screenshot({ path: `${shots}/demo-retired.png`, style: 'header{visibility:hidden}' }); // the picture in docs/old-policies.md
  await p.uncheck('[name=retired-pick][data-key="ClusterPolicy/limit-memory/at-most-4gi"]');
  const got = p.waitForEvent('download'); await p.click('[data-do=retiredSave]'); const file = fs.readFileSync(await (await got).path(), 'utf8');
  ok('you can download the ones you picked', file.match(/^kind: ValidatingPolicy$/gm).length === 2 && !/4Gi/.test(file), file);
  await click('retiredBlock');
  ok('the new ones take over', (await old()).match(/^On$/gm)?.length === 2 && /Not here yet/.test(await old()) && !(await p.evaluate(() => state.error)), await old());
  await click('retiredUndo'); ok('and they go again', !/^On$/m.test(await old()), await old());
  await p.click('[data-do=step][data-i="1"]'); await idle();
  await p.setInputFiles('[name=setup]', { name: 'notes.yaml', mimeType: 'text/yaml', buffer: Buffer.from('a: 1\n') }); await idle();
  ok('it refuses a file that isn’t a setup', /isn't a saved setup/.test(await p.evaluate(() => state.error)), await p.evaluate(() => state.error));
  await p.setInputFiles('[name=setup]', { name: 'diamondkube.yaml', mimeType: 'text/yaml', buffer: setup }); await idle();
  ok('it starts from a setup that you downloaded', await p.evaluate(() => !state.error && state.choices.runtime === 'Block' && state.choices.network === 'Deny') && /Step 3 starts with your answers/.test(await text()), await p.evaluate(() => state.error + JSON.stringify(state.choices)));
  await shot('7-again');
  // The same setup, as if a staging cluster had saved it, where one namespace has another name.
  const openAs = async (name, text) => { await p.setInputFiles('[name=setup]', { name, mimeType: 'text/yaml', buffer: Buffer.from(text) }); await idle(); };
  const staging = setup.toString().replace(/^cluster: .*$/m, 'cluster: another-one').replace(/namespace: payments$/gm, 'namespace: payments-staging').replace(/^answers:$/m, `answers:
  links:
  - {from: frontend/Deployment/storefront, to: payments-staging/Deployment/checkout-api, port: 8443}
  - {from: old-shop/Deployment/web, to: payments-staging/Deployment/checkout-api, port: 8443}
  sites:
    payments-staging/Deployment/checkout-api: [api.example.com, 10.9.8.7:5432]`);
  await openAs('staging.yaml', staging);
  const moving = () => p.innerText('#moving');
  ok('it compares a setup from another cluster', /from another cluster/.test(await moving()) && /There's no namespace old-shop here/.test(await moving()) && await p.isDisabled('#next'), await text());
  await p.click('[data-do=moveLike]'); await idle();
  ok('a namespace can have another name here', /storefront in frontend may connect to checkout-api in payments, port 8443/.test(await moving()) && await p.inputValue('[name=move-as][data-key=payments-staging]') === 'payments', await moving());
  ok('an address waits for you', !await p.isChecked('[name=move-pick][data-key*="10.9.8.7"]') && await p.isChecked('[name=move-pick][data-key*="port 8443"]'));
  await p.check('[name=move-pick][data-key*="10.9.8.7"]'); await idle(); await shot('8-move');
  await click('moveUse'); await next(); await next(); await next();
  const plan = await p.evaluate(() => ({ error: state.error, links: state.plan?.choices.links, sites: state.plan?.choices.sites, runtime: state.plan?.choices.runtime }));
  ok('the preview is about this cluster', !plan.error && plan.runtime === 'Block' && plan.links.length === 1 && plan.links[0].to === 'payments/Deployment/checkout-api' && plan.sites['payments/Deployment/checkout-api'].length === 2, JSON.stringify(plan));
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
