// Fails if a link or picture in the documentation leads nowhere, or if a picture isn't used.
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const pages = execFileSync('git', ['ls-files', '-co', '--exclude-standard', '*.md'], { cwd: root, encoding: 'utf8' }).trim().split('\n').filter(f => fs.existsSync(path.join(root, f)));
const text = f => fs.readFileSync(path.join(root, f), 'utf8').replace(/^```[^]*?^```/gm, '');
// The way GitHub names its anchors
const anchors = f => {
  const seen = {};
  return new Set([...text(f).matchAll(/^#+ (.*)$/gm)].map(m => {
    const a = m[1].replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').toLowerCase().replace(/[^\p{L}\p{N}\- _]/gu, '').replace(/ /g, '-');
    seen[a] = (seen[a] ?? -1) + 1;
    return seen[a] ? `${a}-${seen[a]}` : a;
  }));
};
const wrong = [], used = new Set();
for (const page of pages) {
  const t = text(page).replace(/`[^`\n]*`/g, '');
  for (const [, link] of [...t.matchAll(/\]\(([^)\s]+)\)/g), ...t.matchAll(/(?:src|srcset)="([^"]+)"/g)]) {
    if (/^[a-z]+:/.test(link)) continue;
    const [file, anchor] = link.split('#'), to = file ? path.normalize(path.join(path.dirname(page), file)) : page;
    used.add(to);
    if (!fs.existsSync(path.join(root, to))) wrong.push(`${page}: ${link} doesn't exist`);
    else if (anchor && to.endsWith('.md') && !anchors(to).has(anchor)) wrong.push(`${page}: ${link} has no such heading`);
  }
}
for (const f of fs.readdirSync(path.join(root, 'docs', 'images'))) if (!used.has(path.join('docs', 'images', f))) wrong.push(`docs/images/${f} isn't used`);
console.log(wrong.length ? wrong.join('\n') : `Every link in ${pages.length} pages leads somewhere`);
process.exit(wrong.length ? 1 : 0);
