'use strict';

// What each app may do in Kubernetes. With an audit log, also what it really did, and roles with only that.
const rights = { audited: null };

const accountName = r => `${r.account}-roles`;

// Every account with rights: what's too much, and the smaller role if we know it.
function rightsView() {
  const a = rights.audited, l = a?.rights || ask.rights;
  if (!l) return '';
  const own = l.filter(r => !r.tool), tools = l.filter(r => r.tool), clean = own.filter(r => !r.problems.length).length;
  const lines = (title, items, color = 'text-slate-200') => items?.length ? `<h4 class="label mt-4">${title}</h4><ul class="mt-1 text-sm ${color} list-disc pl-5 space-y-0.5">${items.map(x => `<li class="break-words">${esc(x)}</li>`).join('')}</ul>` : '';
  const card = (r, i) => `<div class="panel p-5 mb-3"><div class="flex flex-wrap items-center justify-between gap-2"><h3 class="font-mono font-bold break-all">${esc(r.account)} <span class="text-slate-400 font-normal">in ${esc(r.namespace)}</span></h3>
      <span class="flex flex-wrap gap-2">${r.tool ? chip('grey', r.tool) : r.problems.length ? chip('amber', 'May do too much') : chip('green', 'Only what it uses')}${r.measured ? chip('grey', 'Compared') : ''}</span></div>
    <p class="text-sm text-slate-400 mt-1">Used by ${esc(r.apps.join(', '))}${r.measured ? `. Compared with a log from ${esc(r.measured)}` : ''}</p>
    ${r.tool ? '<p class="text-sm text-slate-300 mt-3">Its makers chose these permissions, and an update may need others. We leave them alone.</p>' : lines('What zero trust doesn’t accept', r.problems, 'text-amber-200')}
    ${lines('Helps an attacker', r.dangerous, 'text-rose-200')}
    ${r.note ? `<p class="text-sm text-slate-300 mt-4">${esc(r.note)}</p>` : ''}
    ${lines('Used, according to the log', r.uses)}${!r.tool && r.unused?.length ? `<details class="mt-4" ${r.unused.length <= 5 ? 'open' : ''}><summary class="text-sm text-amber-200 cursor-pointer">Never used in the log (${r.unused.length})</summary><ul class="mt-2 text-sm text-slate-300 list-disc pl-5">${r.unused.map(x => `<li class="break-words">${esc(x)}</li>`).join('')}</ul></details>` : ''}
    <details class="mt-4"><summary class="text-sm text-cyan-300 cursor-pointer">Everything it may do (${r.may.length})</summary><ul class="mt-2 text-sm text-slate-300 list-disc pl-5">${r.may.map(x => `<li class="break-words">${esc(x)}</li>`).join('')}</ul></details>
    ${!r.tool && r.yaml ? `<div class="mt-4 pt-4 border-t border-slate-800"><h4 class="font-semibold text-sm">A role with only what it used</h4>
      <pre tabindex="0" class="mt-2 p-3 max-h-80 overflow-auto rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200">${esc(r.yaml)}</pre>
      <button data-do="rightsSave" data-i="${i}" class="btn-soft mt-3">Download ${esc(accountName(r))}.yaml</button>
      <p class="text-sm text-slate-400 mt-4">First add the new one. Then take the old one away, and watch the app:</p>
      <pre class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap break-words">${esc([`kubectl apply -f ${accountName(r)}.yaml`, ...r.then].join('\n'))}</pre>
      <p class="text-sm text-slate-400 mt-2">DiamondKube doesn’t do this for you. If a tool such as Helm made the old role, change it there, or it comes back.</p></div>` : ''}</div>`;
  return `<div class="grid grid-cols-1 lg:grid-cols-5 gap-5"><div class="lg:col-span-3 min-w-0">
      <p class="text-sm text-slate-300 mb-4">${own.length ? `Your own apps use ${count(own.length, 'account')} with permissions. ${clean} of ${own.length} may only do what the app was seen to need.` : 'None of your own apps has permissions in Kubernetes. That’s the best answer.'}</p>
      ${[...own, ...tools].map(r => card(r, l.indexOf(r))).join('')}</div>
    <div class="lg:col-span-2 min-w-0"><div class="panel p-5"><h3 class="font-semibold">Compare with what they really do</h3>
      <p class="text-sm text-slate-400 mt-1">Your cluster knows what an app may do. Only its audit log knows what the app does. Pick that log, and DiamondKube writes roles with only what was used.</p>
      <label class="btn-main mt-4 inline-block cursor-pointer has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-white">Pick your audit log<input type="file" name="rights-log" multiple class="sr-only"></label>
      <p class="text-xs text-slate-400 mt-3">It goes to DiamondKube on this computer and nowhere else, and isn’t kept. With several control plane nodes, each has its own log: pick them all.</p>
      ${a ? `<div class="mt-4 pt-4 border-t border-slate-800 text-sm" id="audited"><p>${count(a.events, 'event')}, from ${esc(a.from)} to ${esc(a.to)}.</p>
        ${a.days < 28 ? `<p class="text-amber-200 mt-2">That’s ${a.days < 1 ? 'less than a day' : count(a.days, 'day')}. Something that an app does once a month may be missing. Use at least four weeks for an app that matters.</p>` : ''}</div>` : ''}
      <details class="mt-4"><summary class="text-sm text-cyan-300 cursor-pointer">I don’t have one</summary><p class="text-sm text-slate-300 mt-2">Kubernetes writes no audit log by itself. Give the API server <span class="font-mono text-xs">--audit-log-path</span>, and <span class="font-mono text-xs">--audit-policy-file</span> with this. It keeps no contents, so no secrets end up in it:</p>
        <pre class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200">apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- level: Metadata
  userGroups: ["system:serviceaccounts"]
- level: None</pre><p class="text-sm text-slate-400 mt-2">In a cloud’s own Kubernetes service, turn it on in the settings and export it with one JSON event on each line.</p></details></div></div></div>`;
}

const RIGHTS_ACTIONS = {
  rightsSave: d => { const r = (rights.audited?.rights || ask.rights)[d.i]; save(accountName(r) + '.yaml', r.yaml); },
};

// Sends an audit log to the server on your own computer. It isn't kept.
function readLog(files) {
  if (!files.length) return;
  run('Reading your audit log…', async () => {
    const all = new Blob([...files].flatMap(f => [f, '\n']));
    const r = await fetch('api/rights-audit', { method: 'POST', headers: { 'X-DiamondKube-Token': token }, body: all }).catch(() => { throw new Error('The log couldn’t be read. Is the wizard still running in your terminal?'); });
    const v = await r.json();
    if (!r.ok) throw new Error(v.error);
    rights.audited = v; ask.rights = v.rights;
  });
}
