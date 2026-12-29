// Every button's action must exist, and exist once: a second one with the same name silently wins.
const fs = require('fs'), path = require('path');
const dir = path.join(__dirname, '../internal/web/static');
const files = fs.readdirSync(dir).filter(f => f.endsWith('.js')).map(f => fs.readFileSync(path.join(dir, f), 'utf8'));
const found = [];
for (const s of files) {
  for (const m of s.matchAll(/^const (?:[A-Z]+_)?ACTIONS = \{\n([\s\S]*?)^\};/gm)) for (const k of m[1].matchAll(/^ {2}(?:async )?(\w+)(?::|\()/gm)) found.push(k[1]);
}
const twice = found.filter((x, i) => found.indexOf(x) !== i);
const used = new Set(files.flatMap(s => [...s.matchAll(/data-do="(\w+)"/g)].map(m => m[1])));
const missing = [...used].filter(x => !found.includes(x));
if (!found.length || twice.length || missing.length) { console.error('Twice:', twice, 'Missing:', missing, 'Found:', found.length); process.exit(1); }
console.log(`${used.size} buttons, ${found.length} actions, each once`);
