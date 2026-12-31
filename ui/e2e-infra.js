// Looks at "Your infrastructure" in a real browser, and says who uses a database that hides its users.
// It needs a disposable cluster with Kyverno, demo/shop.yaml and demo/databases.sh.
const { chromium } = require('playwright-core');
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..'), shots = path.join(root, 'shots', 'infra');
let failed = 0;
const ok = (name, pass, detail = '') => { if (!pass) failed++; console.log((pass ? 'ok    ' : 'FAIL  ') + name + (pass ? '' : '\n      ' + detail)); };

async function main() {
  fs.rmSync(shots, { recursive: true, force: true }); fs.mkdirSync(shots, { recursive: true });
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
  p.on('console', m => m.type() === 'error' && errors.push(m.text())); p.on('pageerror', e => errors.push(String(e)));
  const text = s => p.innerText(s), idle = () => p.waitForFunction(() => !state.busy, null, { timeout: 220000 });
  const shot = async n => { await p.evaluate(() => scrollTo(0, 0)); await p.waitForTimeout(350); await p.screenshot({ path: `${shots}/${n}.png`, fullPage: true }); };
  const next = async () => { await p.click('#next'); await idle(); const all = p.locator('[data-do=part][data-i=all]'); if (await all.count()) await all.click(); };

  await p.goto(url); await idle();
  await p.locator('[data-do=step][data-i="1"]:visible').first().click(); await idle();
  let t = await text('#content');
  ok('the first page lists it', /Database\s+PostgreSQL/.test(t) && /Queue\s+(RabbitMQ, Kafka|Kafka, RabbitMQ)/.test(t) && /Cache\s+Redis/.test(t), t);
  await shot('01-found');
  await next(); await next();
  await p.check('input[value="Audit Only"]'); await p.check('input[name=network][value=App]'); await next();
  t = await text('#infrastructure');
  ok('it says who uses each one, and how it knows', t.includes('web in data uses it. It reads orders-app, the Secret with this one’s password.'.replace('’', "'")) && t.includes('mail in data uses it.') && t.includes('cart in data uses it.'), t);
  ok('it knows the operators', t.includes('Run by CloudNativePG') && t.includes('Run by Strimzi') && t.includes('networkPolicyPeers'), t);
  ok('it lists what runs outside', t.includes('192.0.2.10:5432') && !t.includes('u:p'), t);
  await shot('02-infrastructure');
  await p.click('#infrastructure [data-do=site][data-site="192.0.2.10:5432"]'); await idle();
  ok('only the app that uses it may connect there', await p.evaluate(() => state.choices.sites['data/Deployment/feeder'].join() === '192.0.2.10:5432' && state.plan.yaml.includes('192.0.2.10/32')));
  await p.click('#infrastructure [data-do=pieceFor][data-to="data/StatefulSet/cache"]');
  ok('one click fills in the rest for another app', await p.inputValue('[name=link-to]') === 'data/StatefulSet/cache' && await p.inputValue('[name=link-port]') === '6379');
  await p.selectOption('[name=link-from]', 'data/Deployment/stranger'); await p.click('[data-do=addLink]'); await idle();
  t = await text('#infrastructure');
  ok('and shows what you allowed', t.includes('You allowed these:') && await p.evaluate(() => state.plan.links.length === 1), t);
  await p.click('#infrastructure [data-do=pieceUse][data-from="data/Deployment/stranger"]'); await idle();
  ok('and takes it back', await p.evaluate(() => !state.plan.links.length));
  await p.setViewportSize({ width: 390, height: 844 });
  ok('it fits a phone', await p.evaluate(() => document.documentElement.scrollWidth <= 390));
  await shot('03-phone');
  ok('no errors in the browser', !errors.length, errors.join('\n'));
  await browser.close();
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
