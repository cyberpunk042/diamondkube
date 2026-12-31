'use strict';

// The answer to "How would an attack go on?": the easiest ways from outside to what an attacker wants, as a picture,
// and which single step would cut off the most of them.

const PRIZES = { cluster: ['The whole cluster', '#fb7185'], node: ['A node', '#fb923c'], cloud: ['Your cloud', '#facc15'], data: ['Data', '#38bdf8'], rights: ['Strong rights', '#c084fc'] };
const CUTS = {
  connections: ['Only leave the connections that your apps need', 'The wizard finds them, and closes the rest.', 'wizard', 'Open the wizard'],
  node: ['Take away what gives an app its node', 'The wizard writes the fixes for these apps.', 'wizard', 'Open the wizard'],
  rights: ['Take away rights in Kubernetes that apps don’t use', 'You see for each app which ones those are.', 'rights', 'See what apps may do'],
  cloud: ['Keep apps away from the node’s cloud credentials', 'Any answer other than “Off” for connections does that.', 'wizard', 'Open the wizard'],
};
const shortApp = id => id.split('/')[2];
const cut = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;

// Puts the ways on a grid. Ways that start the same share their boxes, so together they're a tree.
function pathTree(v) {
  const root = { kids: [], title: v.from ? 'Attacker' : 'Outside', sub: v.from ? 'already inside' : 'anyone', paths: [] };
  v.found.forEach((p, i) => {
    let at = root;
    at.paths.push(i);
    for (const s of p.steps) {
      let kid = at.kids.find(k => k.id === s.app);
      if (!kid) at.kids.push(kid = { id: s.app, kids: [], title: shortApp(s.app), sub: 'in ' + s.app.split('/')[0], step: s, paths: [] });
      kid.paths.push(i);
      at = kid;
    }
    at.kids.push({ kids: [], title: PRIZES[p.prize][0], prize: p.prize, path: i, paths: [i] });
  });
  const all = [];
  let row = 0;
  // Every end gets a row of its own. A box stands in the middle of what comes after it.
  const place = (n, column) => {
    n.x = column;
    n.kids.sort((a, b) => !b.prize - !a.prize);
    for (const k of n.kids) place(k, column + 1);
    n.y = n.kids.length ? (n.kids[0].y + n.kids.at(-1).y) / 2 : row++;
    all.push(n);
  };
  place(root, 0);
  return { all, rows: row, columns: Math.max(...all.map(n => n.x)) + 1 };
}

// Draws that tree.
function pathPicture(v) {
  const t = pathTree(v), W = 172, H = 46, DX = 226, DY = 62;
  const on = n => n.paths.includes(ask.path), x = n => 8 + n.x * DX, y = n => 8 + n.y * DY;
  const lines = t.all.flatMap(n => n.kids.map(k => {
    const [x1, y1, x2, y2] = [x(n) + W, y(n) + H / 2, x(k), y(k) + H / 2], m = (x1 + x2) / 2;
    return { on: on(k), svg: `<path d="M${x1} ${y1}C${m} ${y1} ${m} ${y2} ${x2} ${y2}" fill="none" stroke="${on(k) ? PRIZES[v.found[ask.path].prize][1] : '#334155'}" stroke-width="${on(k) ? 2.5 : 1.5}" ${k.step && !k.step.need ? 'stroke-dasharray="5 5"' : ''}/>` };
  })).toSorted((a, b) => a.on - b.on).map(l => l.svg).join('');
  const boxes = t.all.map(n => {
    const color = n.prize ? PRIZES[n.prize][1] : on(n) ? '#e2e8f0' : '#475569';
    const text = n.prize ? `<circle cx="${x(n) + 18}" cy="${y(n) + H / 2}" r="5" fill="${color}"/><text x="${x(n) + 32}" y="${y(n) + H / 2 + 4.5}" fill="#f1f5f9" font-size="13" font-weight="600">${esc(n.title)}</text>`
      : `<text x="${x(n) + 12}" y="${y(n) + 20}" fill="#f1f5f9" font-size="13" font-weight="600">${esc(cut(n.title, 21))}</text><text x="${x(n) + 12}" y="${y(n) + 36}" fill="#94a3b8" font-size="11">${esc(cut(n.sub, 26))}</text>`;
    return `<g ${n.prize ? `data-do="pathPick" data-i="${n.path}" class="cursor-pointer"` : ''}><title>${esc(n.id || n.title)}</title><rect x="${x(n)}" y="${y(n)}" width="${W}" height="${H}" rx="10" fill="${on(n) ? '#0f172a' : '#0b1120'}" stroke="${color}" stroke-width="${on(n) ? 2 : 1}"/>${text}</g>`;
  }).join('');
  const w = t.columns * DX - DX + W + 16, h = t.rows * DY;
  return `<div class="overflow-x-auto" tabindex="0"><svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="${count(v.found.length, 'way')} from ${v.from ? esc(shortApp(v.from)) : 'outside'} to what an attacker wants. The list below says the same in words." class="block">${lines}${boxes}</svg></div>`;
}

// The page: where it starts, the picture, one way in words, and what helps most.
function pathsView() {
  const v = ask.paths;
  if (!v) return '';
  const start = `<label class="block max-w-xl"><span class="label">The attack starts</span><select name="ask-from" class="${field} mt-2"><option value="">Outside your cluster${v.outside.length ? `, at ${count(v.outside.length, 'app')} that people can reach` : ''}</option>${v.apps.map(a => `<option value="${esc(a)}" ${a === v.from ? 'selected' : ''}>Inside ${esc(`${shortApp(a)} (in ${a.split('/')[0]})`)}</option>`).join('')}</select></label>`;
  const unsure = `<ul class="mt-6 space-y-1 text-xs text-slate-400">${['A connection isn’t a break-in. For each step into another app, the attacker still needs a hole there, unless we say that the app before it has the password.', ...v.unsure].map(u => `<li>${esc(u)}</li>`).join('')}</ul>`;
  if (!v.found.length) {
    return `${start}<div class="panel p-5 mt-5"><p class="text-sm text-slate-200">${v.from || v.outside.length ? 'From here we see no way to a node, the cluster, your cloud, a database or strong rights.' : 'We see no app that people outside can reach. Pick an app above, to see what would happen if someone got into it.'}</p></div>${unsure}`;
  }
  const p = v.found[ask.path] || v.found[0];
  const [title, color] = PRIZES[p.prize];
  const steps = p.steps.map((s, i) => `<li class="flex gap-3"><span class="shrink-0 w-6 h-6 rounded-full border border-slate-600 text-xs flex items-center justify-center">${i + 1}</span><div class="min-w-0"><p class="font-mono text-sm text-cyan-300 break-all">${esc(shortApp(s.app))} <span class="text-slate-400 font-sans">in ${esc(s.app.split('/')[0])}</span> ${s.tool ? chip('grey', s.tool) : ''}</p><p class="text-sm text-slate-300 break-words">${esc(s.how)}</p>${s.hole ? '' : '<p class="text-sm text-rose-200">No other hole needed.</p>'}</div></li>`).join('');
  const most = Math.max(...v.cuts.map(c => v.of - c.left), 0);
  return `${start}
    <p class="text-sm text-slate-300 mt-5">${count(v.of, 'thing')} an attacker wants ${v.of === 1 ? 'is' : 'are'} in reach${v.of > v.found.length ? `. Here are the ${v.found.length} worst` : ''}. A dashed line is a connection that none of your apps seems to need.</p>
    <div class="panel p-4 mt-3">${pathPicture(v)}</div>
    <div class="grid grid-cols-1 lg:grid-cols-5 gap-5 mt-5"><div class="lg:col-span-3 min-w-0">
      <label class="block"><span class="label">One way, step by step</span><select name="ask-path" class="${field} mt-2">${v.found.map((x, i) => `<option value="${i}" ${x === p ? 'selected' : ''}>${esc(`${PRIZES[x.prize][0]}, by ${shortApp(x.steps.at(-1).app)}`)}</option>`).join('')}</select></label>
      <div class="panel p-5 mt-3" id="path"><ol class="space-y-4">${steps}<li class="flex gap-3"><svg width="24" height="24" class="shrink-0" aria-hidden="true"><circle cx="12" cy="12" r="6" fill="${color}"/></svg><div class="min-w-0"><p class="font-semibold">${title}</p><p class="text-sm text-slate-300 break-words">${esc(p.text)}</p></div></li></ol>
        <p class="text-sm text-slate-400 mt-4">For this way, they need a hole in ${count(p.holes, 'app')}.</p></div></div>
      <div class="lg:col-span-2 min-w-0"><h3 class="label mb-2">What helps most</h3>${v.cuts.length ? `<ul class="space-y-3">${v.cuts.map(c => { const [t, text, to, button] = CUTS[c.id], n = v.of - c.left; return `<li class="panel p-4"><div class="flex items-baseline justify-between gap-3"><p class="font-semibold text-sm">${t}</p><span class="text-sm ${n === most ? 'text-emerald-300 font-bold' : 'text-slate-300'} whitespace-nowrap">${n} of ${v.of} gone</span></div><p class="text-sm text-slate-400 mt-1">${text}</p><button data-do="askGo" data-i="${to}" class="btn-soft mt-3 !py-1.5 !text-xs">${button}</button></li>`; }).join('')}</ul><p class="text-xs text-slate-400 mt-3">Each counted on its own.</p>` : '<p class="text-sm text-slate-300">None of the usual steps would cut these off. They go through tools that need strong rights for their work.</p>'}</div></div>
    ${unsure}`;
}
