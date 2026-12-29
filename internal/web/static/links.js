'use strict';

// "App by app": every app's own connections, what's open right now, and what you allow yourself.
const denies = () => ['Deny', 'App'].includes(state.choices.network);
const live = { found: null, from: '', to: '', port: '', problem: '' };

const appOf = id => { const [ns, , name] = id.split('/'); return `${name} in ${ns}`; };
const sameLink = (a, b) => a.from === b.from && a.to === b.to && a.port === b.port;
const isAllowed = l => (state.choices.links || []).some(x => sameLink(x, l));

// The websites and addresses that are open for a namespace, or for one app of it.
function sitesAt(key) {
  const n = state.plan.network.find(n => n.namespace === key.split('/')[0]);
  return (key.includes('/') ? n.apps?.find(a => a.app === key)?.sites : n.byName) || [];
}

const siteButton = (key, s, on) => `<button data-do="site" data-ns="${esc(key)}" data-site="${esc(s)}" aria-label="${on ? 'Stop allowing' : 'Allow'} ${esc(s)}" class="btn-soft !py-1.5 max-w-full break-all">${on ? '✕' : '+'} ${esc(s)}</button>`;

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

// Connections that no setting mentions: the open ones we can see, and those that you know of.
function links() {
  if (state.choices.network !== 'App') return '';
  const f = live.found, mine = state.choices.links || [], ids = state.plan.network.flatMap(n => (n.apps || []).map(a => a.app));
  const row = (l, on, note) => `<li class="py-2.5 flex flex-wrap items-center justify-between gap-2"><span class="text-sm min-w-0 break-words"><span class="text-slate-100">${esc(appOf(l.from))} → ${esc(appOf(l.to))}, port ${l.port}</span>${note ? ` <span class="text-slate-400">${note}</span>` : ''}</span>
    <button data-do="link" data-from="${esc(l.from)}" data-to="${esc(l.to)}" data-port="${l.port}" data-seen="${l.seen ? 1 : ''}" class="btn-soft !py-1.5">${on ? 'Stop allowing it' : 'Allow it'}</button></li>`;
  const fresh = f ? f.links.filter(l => !isAllowed(l)) : [], away = f ? Object.entries(f.outside) : [];
  const pick = (name, title) => `<label class="block text-xs text-slate-400 min-w-0 flex-1 basis-48">${title}<select name="link-${name}" class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-slate-100"><option value="">Pick an app</option>${ids.map(i => `<option value="${esc(i)}" ${live[name] === i ? 'selected' : ''}>${esc(appOf(i))}</option>`).join('')}</select></label>`;
  return `<div class="panel p-5 mb-5"><div class="flex flex-wrap items-start justify-between gap-3"><div class="max-w-xl"><h3 class="font-semibold">Did we miss a connection?</h3>
    <p class="text-sm text-slate-400 mt-1">We read your apps’ settings, but can’t see an address that’s kept in a Secret or inside an image. This looks at the connections that are open right now. It runs <span class="font-mono">cat /proc/net/tcp</span> once in each app and changes nothing.</p></div>
    <button data-do="look" class="btn-soft">${f ? 'Look again' : 'Look at live connections'}</button></div>
    ${f ? `<p class="text-sm text-slate-300 mt-4">We looked inside ${count(f.looked, 'pod')}. ${f.known ? `Your settings already explain ${count(f.known, 'connection')}. ` : ''}${f.links.length ? '' : 'We saw no other connection between your apps right now.'} An app that connects rarely, such as at night, doesn’t show up.</p>
      ${fresh.length ? `<h4 class="label mt-4">Open now, and not in any setting</h4><ul class="divide-y divide-slate-800">${fresh.map(l => row(l, false)).join('')}</ul>
        <p class="text-sm text-amber-200 mt-1">Allow only what you recognise. A connection that surprises you could be an attacker’s.</p>` : ''}
      ${away.length ? `<h4 class="label mt-4">Open now, to places outside</h4><ul class="divide-y divide-slate-800">${away.map(([id, l]) => `<li class="py-2.5 text-sm"><span class="text-slate-100">${esc(appOf(id))}</span><span class="flex flex-wrap gap-2 mt-2">${l.slice(0, 12).map(s => siteButton(id, s, sitesAt(id).includes(s))).join('')}</span></li>`).join('')}</ul>
        <p class="text-sm text-slate-400 mt-1">Large websites change their addresses often. ${state.plan.byName ? 'For those, allow the name instead.' : ''}</p>` : ''}
      ${f.blind.length ? `<p class="text-sm text-amber-200 mt-3">We couldn’t look inside ${esc(f.blind.map(appOf).join(', '))}, because there’s no <span class="font-mono">cat</span> in the image.</p>` : ''}` : ''}
    ${mine.length ? `<h4 class="label mt-5">You allowed these</h4><ul class="divide-y divide-slate-800">${mine.map(l => row(l, true, l.seen ? 'We saw it.' : '')).join('')}</ul>` : ''}
    <details class="mt-4" ${live.from || live.to || live.problem ? 'open' : ''}><summary class="text-sm text-cyan-300 cursor-pointer">Allow a connection that you know of</summary>
      <div class="flex flex-wrap items-end gap-2 mt-3">${pick('from', 'From')}${pick('to', 'To')}<label class="block text-xs text-slate-400 w-28">Port it listens on<input name="link-port" inputmode="numeric" maxlength="5" value="${esc(live.port)}" class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-100"></label>
      <button data-do="addLink" class="btn-soft !py-2">Allow it</button></div>${live.problem ? `<p class="text-sm text-amber-200 mt-2" role="alert">${esc(live.problem)}</p>` : ''}</details></div>`;
}

function setLinks(l) {
  const before = state.choices.links, keep = state.picked;
  state.choices.links = l;
  run('Updating the preview…', async () => {
    try { await loadPlan(); } catch (e) { state.choices.links = before; throw e; }
    state.picked = keep;
  });
}

const LINK_ACTIONS = {
  look: () => run('Looking at open connections…', async () => { live.found = await call('live', {}); }),
  link: d => {
    const l = { from: d.from, to: d.to, port: +d.port, ...d.seen && { seen: true } }, mine = state.choices.links || [];
    setLinks(isAllowed(l) ? mine.filter(x => !sameLink(x, l)) : [...mine, l]);
  },
  addLink: () => {
    const port = +live.port;
    live.problem = !live.from || !live.to ? 'Pick both apps.' : live.from === live.to ? 'An app can always connect to itself.' : !(Number.isInteger(port) && port > 0 && port < 65536) ? 'Fill in the port, a number up to 65535.' : '';
    if (live.problem) return render();
    const l = { from: live.from, to: live.to, port };
    live.from = live.to = live.port = '';
    if (!isAllowed(l)) setLinks([...(state.choices.links || []), l]); else render();
  },
};
