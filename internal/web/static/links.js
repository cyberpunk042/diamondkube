'use strict';

// "App by app": every app's own connections, what's open right now, and what you allow yourself.
const denies = () => ['Deny', 'App'].includes(state.choices.network);
const live = { found: null, from: '', to: '', port: '', problem: '' };
const isDoor = v => /^(gateway|ingress)\//.test(v), sameWay = (a, b) => ['door', 'host', 'to', 'port'].every(k => a[k] === b[k]);
const ANYONE = '*', OUTSIDE = '>'; // everyone who calls, and a place outside the cluster

const appOf = id => { if (id === ANYONE) return 'everyone'; const [ns, , name] = id.split('/'); return name ? `${name} in ${ns}` : `every app in ${ns}`; };
const sameLink = (a, b) => a.from === b.from && a.to === b.to && a.port === b.port;
const isAllowed = l => (state.choices.links || []).some(x => sameLink(x, l));

// The websites and addresses that are open for a namespace, or for one app of it.
const sitesAt = key => state.choices.sites?.[key] || [];

const siteButton = (key, s, on) => `<button data-do="site" data-ns="${esc(key)}" data-site="${esc(s)}" aria-label="${on ? 'Stop allowing' : 'Allow'} ${esc(s)}" class="btn-soft !py-1.5 max-w-full break-all">${on ? '✕' : '+'} ${esc(s)}</button>`;

// The field for a place outside the cluster.
function siteBox(key) {
  const example = state.plan.byName ? 'api.example.com, *.example.com or 203.0.113.7:5432' : '203.0.113.7:5432 or 203.0.113.0/24';
  return `<div class="flex flex-wrap items-end gap-2 mt-3"><label class="block text-xs text-slate-400 min-w-0 flex-1">Allow a place outside the cluster, such as ${example}
      <input name="site" data-ns="${esc(key)}" maxlength="260" autocomplete="off" spellcheck="false" class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-100"></label>
      <button data-do="addSite" data-ns="${esc(key)}" class="btn-soft !py-2">Allow it</button></div>`;
}

// What each app of a namespace may do.
function eachApp(n) {
  if (state.choices.network !== 'App') return '';
  if (!n.apps?.length) return n.appsWhy ? `<p class="text-sm text-amber-200 mt-3">These apps share one rule and can connect to each other. ${esc(n.appsWhy)}</p>` : '';
  const list = (title, l, none) => `<h5 class="text-xs text-slate-400 mt-3">${title}</h5>${l.length ? `<ul class="mt-1 text-sm text-slate-300 list-disc pl-5">${l.map(x => `<li class="break-words"><span class="text-slate-100">${esc(x.to)}.</span> <span class="text-slate-400">${esc(x.why)}</span></li>`).join('')}</ul>` : `<p class="text-sm text-slate-300 mt-1">${none}</p>`}`;
  return `<h4 class="label mt-5">Each app</h4><div class="mt-2 space-y-3">${n.apps.map(a => `<div class="p-4 rounded-lg bg-obsidian-900 border border-slate-800"><h4 class="font-mono text-sm text-cyan-300 break-all">${esc(a.name)}</h4>
    ${list('May connect to', a.calls, 'Nothing')}${list('Other apps that may connect to it', a.calledBy, 'None')}
    ${a.sites?.length ? `<div class="flex flex-wrap gap-2 mt-3">${a.sites.map(s => siteButton(a.app, s, true)).join('')}</div>` : ''}${n.outside ? '' : siteBox(a.app)}</div>`).join('')}</div>`;
}

// Every connection between two sides that a person wants, and what it means here.
const linkable = () => ['Separate', 'Deny', 'App'].includes(state.choices.network) || state.choices.mesh !== 'Off';

// One connection, with a button to allow or close it.
function linkRow(l, on, notes) {
  return `<li class="py-2.5"><div class="flex flex-wrap items-center justify-between gap-2"><span class="text-sm min-w-0 break-words text-slate-100">${esc(appOf(l.from))} → ${esc(appOf(l.to))}, port ${l.port}</span>
    <button data-do="link" data-from="${esc(l.from)}" data-to="${esc(l.to)}" data-port="${l.port}" data-seen="${l.seen ? 1 : ''}" class="btn-soft !py-1.5">${on ? 'Close it' : 'Allow it'}</button></div>${notes || ''}</li>`;
}

// The panel on step 4 where you open a connection between any two apps.
function links() {
  if (!linkable()) return '';
  const p = state.plan, spaces = [...new Set(p.results.map(w => w.namespace))].sort(), ids = p.results.map(w => ({ id: `${w.namespace}/${w.kind}/${w.name}`, ports: w.ports || [] })).sort((a, b) => appOf(a.id).localeCompare(appOf(b.id)));
  const option = (v, t, side) => `<option value="${esc(v)}" ${live[side] === v ? 'selected' : ''}>${esc(t)}</option>`, apps = side => `<optgroup label="One app">${ids.map(a => option(a.id, appOf(a.id), side)).join('')}</optgroup>`;
  const pick = (name, title, options) => `<label class="block text-xs text-slate-400 min-w-0 flex-1 basis-48">${title}<select name="link-${name}" class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-slate-100"><option value="">Pick one</option>${options}</select></label>`;
  const box = (name, title, size, more) => `<label class="block text-xs text-slate-400 ${size}">${title}<input name="link-${name}" autocomplete="off" spellcheck="false" value="${esc(live[name] || '')}" ${more} class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-100"></label>`;
  const door = isDoor(live.from), doorName = id => p.doors.find(d => d.id === id)?.title || id;
  const away = live.to === OUTSIDE && !door, ports = ids.find(a => a.id === live.to)?.ports || [], sites = Object.entries(state.choices.sites || {}).flatMap(([k, l]) => l.map(s => [k, s]));
  const note = l => (l.problem ? `<p class="text-sm text-amber-200 mt-1">This doesn’t work now. ${esc(l.problem)}</p>` : '') + (l.notes || []).map(n => `<p class="text-sm text-slate-400 mt-1">${esc(n)}</p>`).join('') + (l.seen ? '<p class="text-sm text-slate-400 mt-1">We saw it.</p>' : '');
  return `<div class="panel p-5 mb-5 scroll-mt-6" id="open-connection" data-jump="Open a connection"><h3 class="font-semibold">Open a connection</h3>
    <p class="text-sm text-slate-400 mt-1">Pick two sides, and we write the rules for both${state.choices.mesh === 'Off' ? '' : ', also when only one of them is in the mesh'}. The port is the one that the app itself listens on.</p>
    <div class="flex flex-wrap items-end gap-2 mt-4">${pick('from', 'From', (p.doors.length ? `<optgroup label="Visitors, by the name of your site">${p.doors.map(d => option(d.id, d.title, 'from')).join('')}</optgroup>` : '') + option(ANYONE, 'Everyone, also outside the cluster', 'from') + apps('from') + `<optgroup label="Every app of a namespace">${spaces.map(s => option(s, s, 'from')).join('')}</optgroup>`)}
      ${pick('to', 'To', (denies() && !door ? option(OUTSIDE, 'A place outside the cluster', 'to') : '') + apps('to'))}
      ${away ? box('site', p.byName ? 'Website or address, such as api.example.com' : 'Address, such as 203.0.113.7:5432', 'min-w-0 flex-1 basis-48', 'maxlength="260"') : box('port', 'Port', 'w-28', 'inputmode="numeric" maxlength="5"')}
      ${door ? box('host', 'Name of the site, such as shop.example.com', 'min-w-0 flex-1 basis-48', 'maxlength="253"') : ''}${live.from.startsWith('ingress/') ? box('cert', 'Secret with its certificate, if you have one', 'min-w-0 flex-1 basis-48', 'maxlength="253"') : ''}
      <button data-do="addLink" class="btn-main !py-2">Open it</button></div>
    ${ports.length && !away ? `<p class="flex flex-wrap items-center gap-2 mt-2 text-xs text-slate-400">It listens on ${ports.map(n => `<button data-do="linkPort" data-port="${n}" class="btn-soft !py-1 font-mono">${n}</button>`).join('')}</p>` : ''}
    ${away && !p.byName ? `<p class="text-sm text-slate-400 mt-2">${esc(p.byNameWhy || '')} So give an address or a range.</p>` : ''}
    ${door ? '<p class="text-sm text-slate-400 mt-2">We write the route, and only what lets visitors in may reach the app. The name itself must point to it, at whoever manages your names.</p>' : ''}
    ${live.problem ? `<p class="text-sm text-amber-200 mt-2" role="alert">${esc(live.problem)}</p>` : ''}
    ${p.ways.length || p.links.length || sites.length ? `<h4 class="label mt-5">You opened these</h4><ul class="divide-y divide-slate-800">${p.ways.map((w, i) => `<li class="py-2.5"><div class="flex flex-wrap items-center justify-between gap-2"><span class="text-sm min-w-0 break-words text-slate-100">Visitors of ${esc(w.host)} → ${esc(appOf(w.to))}, port ${w.port}</span>
        <button data-do="way" data-at="${i}" class="btn-soft !py-1.5">Close it</button></div><p class="text-sm text-slate-400 mt-1">${esc(doorName(w.door))}${p.doors.find(d => d.id === w.door)?.at?.length ? ', at ' + esc(p.doors.find(d => d.id === w.door).at.join(', ')) : ''}.</p>${note(w)}</li>`).join('')}
      ${p.links.map(l => linkRow(l, true, note(l))).join('')}
      ${sites.map(([k, s]) => `<li class="py-2.5 flex flex-wrap items-center justify-between gap-2"><span class="text-sm text-slate-100 min-w-0 break-all">${esc(appOf(k))} → ${esc(s)}${lostWhy(k, s) ? ` <span class="text-amber-200">This doesn’t work now. ${esc(lostWhy(k, s))}</span>` : ''}</span><button data-do="site" data-ns="${esc(k)}" data-site="${esc(s)}" class="btn-soft !py-1.5">Close it</button></li>`).join('')}</ul>` : ''}</div>` + learned() + seen();
}

// What the apps stand on: where each piece runs, who uses it, and who else might.
function infrastructure() {
  const p = state.plan, c = state.choices, byApp = c.network === 'App' || c.mesh === 'App';
  if (!p.pieces?.length || !linkable()) return '';
  const use = (x, id, on) => `<button data-do="pieceUse" data-from="${esc(id)}" data-to="${esc(x.id)}" aria-label="${on ? 'Stop allowing' : 'Allow'} ${esc(appOf(id))} to use ${esc(x.name)}" class="btn-soft !py-1.5 max-w-full break-all">${on ? '✕' : '+'} ${esc(appOf(id))}</button>`;
  const who = (x, none) => x.users.length ? `<ul class="mt-2 text-sm text-slate-300 list-disc pl-5">${x.users.map(u => `<li><span class="text-slate-100">${esc(appOf(u.app))} uses it.</span> <span class="text-slate-400">${esc(u.why)}</span></li>`).join('')}</ul>` : none;
  const notes = x => x.notes.map(n => `<p class="text-sm text-slate-400 mt-2">${esc(n)}</p>`).join('');
  const inside = x => {
    const mine = [...new Set((c.links || []).filter(l => l.to === x.id && !x.users.some(u => u.app === l.from)).map(l => l.from))], maybe = byApp ? x.maybe.filter(id => !mine.includes(id)) : [];
    return `${x.public ? `<p class="text-sm text-amber-200 mt-2">The service ${esc(x.public)} opens it to the outside, so our rules leave it open too. If nobody out there needs it, make that service a ClusterIP.</p>` : ''}
      ${who(x, mine.length ? '' : `<p class="text-sm ${byApp ? 'text-amber-200' : 'text-slate-400'} mt-2">We couldn’t see which app uses it.${byApp ? ' Until you say so, every app would be cut off from it.' : ''}</p>`)}${notes(x)}
      ${mine.length ? `<p class="text-sm text-slate-300 mt-3">You allowed these:</p><div class="flex flex-wrap gap-2 mt-2">${mine.map(id => use(x, id, true)).join('')}</div>` : ''}
      ${maybe.length ? `<p class="text-sm text-slate-300 mt-3">These apps read a Secret, so one of them could use it too. Pick those that do:</p><div class="flex flex-wrap gap-2 mt-2">${maybe.map(id => use(x, id, false)).join('')}</div>` : ''}
      <button data-do="pieceFor" data-to="${esc(x.id)}" class="btn-soft mt-3">Open it for another app</button>`;
  };
  const outside = x => `${who(x, '<p class="text-sm text-slate-400 mt-2">A config map mentions it, and we couldn’t see which app reads that.</p>')}
    ${denies() && x.users.length ? p.byName || /^[\d.:]+$/.test(x.id) ? `<p class="text-sm text-slate-300 mt-3">Let only these connect to it:</p><div class="flex flex-wrap gap-2 mt-2">${x.users.map(u => `<button data-do="site" data-ns="${esc(u.app)}" data-site="${esc(x.id)}" class="btn-soft !py-1.5 max-w-full break-all">${sitesAt(u.app).includes(x.id) ? '✕' : '+'} ${esc(appOf(u.app))}</button>`).join('')}</div>`
      : `<p class="text-sm text-amber-200 mt-3">It would be cut off. ${esc(p.byNameWhy || '')} So open its address instead: pick “A place outside the cluster” under “Open a connection”.</p>` : ''}`;
  const row = x => `<li class="py-4"><div class="flex flex-wrap items-center gap-2"><span class="font-mono text-sm text-cyan-300 break-all">${esc(x.where === 'outside' ? x.name : appOf(x.id))}</span>${chip('grey', x.product)}${x.runner ? chip('grey', 'Run by ' + x.runner) : ''}${x.public && x.ports.length ? chip('red', 'Open outside the cluster') : ''}</div>${x.where === 'outside' ? outside(x) : inside(x)}</li>`;
  const data = p.pieces.filter(x => x.ports.length), here = data.filter(x => x.where !== 'outside'), away = data.filter(x => x.where === 'outside'), tools = p.pieces.filter(x => !x.ports.length);
  return `<div class="panel p-5 mb-5 scroll-mt-6" id="infrastructure" data-jump="Infrastructure"><h3 class="font-semibold">Your infrastructure</h3>
    <p class="text-sm text-slate-400 mt-1">What your apps stand on. We recognise it by its images, and by addresses in your apps’ settings. An address in a Secret stays hidden from us: we never read those, and only see which app reads which one.</p>
    ${here.length ? `<h4 class="label mt-5">Databases, queues, storage and AI models in the cluster</h4><ul class="divide-y divide-slate-800">${here.map(row).join('')}</ul>` : ''}
    ${away.length ? `<h4 class="label mt-5">Outside the cluster</h4><ul class="divide-y divide-slate-800">${away.map(row).join('')}</ul>` : ''}
    ${tools.length ? `<h4 class="label mt-5">Tools</h4><p class="text-sm text-slate-400 mt-1">These keep what they need. “Connections” below shows what stays open for them.</p><ul class="mt-2 text-sm text-slate-300 list-disc pl-5">${Object.entries(Object.groupBy(tools, x => x.kind)).map(([k, l]) => `<li><span class="text-slate-100">${esc(k)}:</span> <span class="text-slate-400">${esc([...new Set(l.map(x => x.product))].join(', '))}</span></li>`).join('')}</ul>` : ''}</div>`;
}

// Why a website that you allowed doesn't work now, or ''.
const lostWhy = (k, s) => state.plan.network.flatMap(n => n.lost || []).find(l => l.for === k && l.site === s)?.why || '';

// Connections that no setting mentions, but that are open right now.
function seen() {
  if (state.choices.network !== 'App') return '';
  const f = live.found, fresh = f ? f.links.filter(l => !isAllowed(l)) : [], away = f ? Object.entries(f.outside) : [];
  return `<div class="panel p-5 mb-5"><div class="flex flex-wrap items-start justify-between gap-3"><div class="max-w-xl"><h3 class="font-semibold">Did we miss a connection?</h3>
    <p class="text-sm text-slate-400 mt-1">We read your apps’ settings, but can’t see an address that’s kept in a Secret or inside an image. This looks at the connections that are open right now. It runs <span class="font-mono">cat /proc/net/tcp</span> once in each app and changes nothing.</p></div>
    <button data-do="look" class="btn-soft">${f ? 'Look again' : 'Look at live connections'}</button></div>
    ${f ? `<p class="text-sm text-slate-300 mt-4">We looked inside ${count(f.looked, 'pod')}. ${f.known ? `Your settings already explain ${count(f.known, 'connection')}. ` : ''}${f.links.length ? '' : 'We saw no other connection between your apps right now.'} An app that connects rarely, such as at night, doesn’t show up.</p>
      ${fresh.length ? `<h4 class="label mt-4">Open now, and not in any setting</h4><ul class="divide-y divide-slate-800">${fresh.map(l => linkRow(l, false)).join('')}</ul>
        <p class="text-sm text-amber-200 mt-1">Allow only what you recognise. A connection that surprises you could be an attacker’s.</p>` : ''}
      ${away.length ? `<h4 class="label mt-4">Open now, to places outside</h4><ul class="divide-y divide-slate-800">${away.map(([id, l]) => `<li class="py-2.5 text-sm"><span class="text-slate-100">${esc(appOf(id))}</span><span class="flex flex-wrap gap-2 mt-2">${l.slice(0, 12).map(s => siteButton(id, s, sitesAt(id).includes(s))).join('')}</span></li>`).join('')}</ul>
        <p class="text-sm text-slate-400 mt-1">Large websites change their addresses often. ${state.plan.byName ? 'For those, allow the name instead.' : ''}</p>` : ''}
      ${f.blind.length ? `<p class="text-sm text-amber-200 mt-3">We couldn’t look inside ${esc(f.blind.map(appOf).join(', '))}, because there’s no <span class="font-mono">cat</span> in the image.</p>` : ''}` : ''}</div>`;
}

// Changes a list of what you allow. One that the server refuses isn't kept.
function setLinks(l, what = 'links') {
  const before = state.choices[what], keep = state.picked;
  state.choices[what] = l;
  run('Updating the preview…', async () => {
    try { await loadPlan(); } catch (e) { state.choices[what] = before; throw e; }
    state.picked = keep;
  });
}

const LINK_ACTIONS = {
  pieceUse: d => {
    const x = state.plan.pieces.find(x => x.id === d.to), mine = state.choices.links || [], theirs = l => l.from === d.from && l.to === d.to;
    setLinks(mine.some(theirs) ? mine.filter(l => !theirs(l)) : [...mine, ...x.ports.map(port => ({ from: d.from, to: d.to, port }))]);
  },
  pieceFor: d => {
    live.to = d.to; live.from = ''; live.port = String(state.plan.pieces.find(x => x.id === d.to).ports[0]); render();
    const from = document.querySelector('[name="link-from"]');
    from.scrollIntoView({ block: 'center' }); from.focus();
  },
  look: () => run('Looking at open connections…', async () => { live.found = await call('live', {}); }),
  link: d => {
    const l = { from: d.from, to: d.to, port: +d.port, ...d.seen && { seen: true } }, mine = state.choices.links || [];
    setLinks(isAllowed(l) ? mine.filter(x => !sameLink(x, l)) : [...mine, l]);
  },
  way: d => setLinks((state.plan.choices.ways || []).filter((_, i) => i !== +d.at), 'ways'),
  linkPort: d => { live.port = d.port; render(); },
  addLink: () => {
    const port = +live.port, away = live.to === OUTSIDE, site = away ? cleanSite(live.site || '') : '';
    const host = (live.host || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, '');
    live.problem = !live.from || !live.to ? 'Pick both sides.' : live.from === live.to ? 'An app can always connect to itself.'
      : away ? (live.from === ANYONE ? 'Pick an app or a namespace that connects out.' : site ? '' : 'Fill in where it connects to.')
      : !(Number.isInteger(port) && port > 0 && port < 65536) ? 'Fill in the port, a number up to 65535.' : isDoor(live.from) && !/^(\*\.)?([a-z0-9-]+\.)+[a-z0-9-]+$/.test(host) ? 'Fill in the name that visitors use, such as shop.example.com.' : '';
    if (live.problem) return render();
    if (isDoor(live.from)) {
      const cert = live.from.startsWith('ingress/') && (live.cert || '').trim(), w = { door: live.from, host, to: live.to, port, ...cert && { cert } };
      live.from = live.to = live.port = live.host = live.cert = '';
      return setLinks([...(state.choices.ways || []).filter(x => !sameWay(x, w)), w], 'ways');
    }
    const l = { from: live.from, to: live.to, port };
    live.from = live.to = live.port = live.site = '';
    if (away) return nameSites(l.from, [...new Set([...(state.choices.sites?.[l.from] || []), site])]);
    if (!isAllowed(l)) setLinks([...(state.choices.links || []), l]); else render();
  },
};
