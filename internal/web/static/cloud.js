'use strict';

// The answer to "What may they do in your cloud?": every way from an app into your cloud account. With the cloud's own
// export, also what each one may do there.

// One way in.
function cloudCard(a) {
  const list = (title, items, color) => items.length ? `<h4 class="label mt-4">${title}</h4><ul class="mt-1 text-sm ${color} list-disc pl-5 space-y-0.5">${items.map(x => `<li class="break-words">${esc(x)}</li>`).join('')}</ul>` : '';
  const mark = a.key ? chip('red', 'A key that never ends') : a.shut ? chip('grey', 'Not let in') : a.dangerous.length && !a.tool ? chip('red', 'Helps an attacker') : a.problems.length ? chip('amber', 'Change this') : a.known ? chip('green', 'Nothing dangerous we know') : chip('grey', 'Rights not known yet');
  return `<li class="panel p-5"><div class="flex flex-wrap items-center justify-between gap-2"><div class="flex flex-wrap items-center gap-2 min-w-0"><span class="font-mono text-cyan-300 break-all">${esc(a.apps.join(', ') || 'Every node')}</span>${a.namespace ? `<span class="text-xs text-slate-400">in ${esc(a.namespace)}</span>` : ''}${chip('grey', a.cloud)}${a.tool ? chip('grey', a.tool) : ''}</div>${mark}</div>
    <p class="text-sm text-slate-300 mt-2 break-words">${esc(a.way)}${a.account ? `. Account ${esc(a.account)}` : ''}</p>
    ${a.identity ? `<p class="font-mono text-xs text-slate-400 mt-1 break-all">${esc(a.identity)}</p>` : ''}
    ${a.tool && a.dangerous.length ? '<p class="text-sm text-slate-300 mt-3">This tool needs strong rights for its work. Compare them with what its makers ask for.</p>' : ''}
    ${list(a.shut ? 'This role would help an attacker' : 'Helps an attacker', a.dangerous, 'text-rose-200')}${list('What should change', a.problems, 'text-amber-200')}
    ${a.may.length ? `<details class="mt-4"><summary class="text-sm text-cyan-300 cursor-pointer">Everything it may do (${a.may.length})</summary><ul class="mt-2 text-sm text-slate-300 list-disc pl-5">${a.may.map(x => `<li class="break-words">${esc(x)}</li>`).join('')}</ul></details>` : a.known ? '<p class="text-sm text-slate-300 mt-3">It may do nothing, as far as these files say.</p>' : ''}
    ${a.unsure.length ? `<ul class="mt-3 space-y-1 text-xs text-slate-400">${a.unsure.map(u => `<li class="break-words">${esc(u)}</li>`).join('')}</ul>` : ''}</li>`;
}

// Every way in, the worst first, and how to get the export.
function cloudView() {
  const v = ask.cloud;
  if (!v) return '';
  const weight = a => (a.tool ? 0 : 100) * (a.key + (a.shut ? 0 : 2 * a.dangerous.length) + a.problems.length) + a.dangerous.length;
  const l = v.access.toSorted((a, b) => weight(b) - weight(a)), node = v.node.length;
  const nodes = !node ? '' : `<div class="panel p-5 mb-4"><h3 class="font-semibold text-amber-200">${count(node, 'app')} can take the credentials of the node itself</h3>
      <p class="text-sm text-slate-300 mt-1">Every machine in ${esc(v.name)} can ask the cloud who it is, and so can each app that may connect there. No app of yours should need that.</p>
      <p class="text-sm text-slate-400 mt-2 break-words">${esc(v.node.slice(0, 12).join(', '))}${node > 12 ? ` and ${node - 12} more` : ''}</p>
      <button data-do="askGo" data-i="wizard" class="btn-soft mt-3">Close it with the wizard</button></div>`;
  const open = v.open.length ? `<div class="panel p-5 mb-4"><h3 class="font-semibold text-rose-200">Any account in this cluster could take these roles</h3><p class="text-sm text-slate-300 mt-1">Their trust doesn’t say which account they’re for. Name it there, with StringEquals on “sub”.</p><ul class="mt-2 text-sm text-slate-200 list-disc pl-5">${v.open.map(o => `<li class="break-words">${esc(o)}</li>`).join('')}</ul></div>` : '';
  return `<div class="grid grid-cols-1 lg:grid-cols-5 gap-5"><div class="lg:col-span-3 min-w-0">
      ${open}${nodes}${l.length ? `<ul class="space-y-3">${l.map(cloudCard).join('')}</ul>` : `<p class="text-sm text-slate-300">We see no app with an identity or a key of its own in a cloud.${v.name === 'Google Cloud' && !v.read ? ' On Google Cloud, that can also be set up without a trace in the cluster. Only your project’s policy shows it.' : ''}</p>`}
      ${v.nodeRoles.length ? `<h3 class="label mt-6 mb-2">Your nodes</h3><ul class="space-y-3">${v.nodeRoles.map(cloudCard).join('')}</ul>` : ''}</div>
    <div class="lg:col-span-2 min-w-0"><div class="panel p-5"><h3 class="font-semibold">See what they may do there</h3>
      <p class="text-sm text-slate-400 mt-1">Your cluster knows who an app is in the cloud. Only the cloud knows what that one may do. DiamondKube never signs in to it. You do, and give it the files:</p>
      ${v.commands.length ? `<pre tabindex="0" class="mt-3 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap break-words">${esc(v.commands.join('\n\n'))}</pre><p class="text-xs text-slate-400 mt-2">These commands only read.</p>` : '<p class="text-sm text-slate-300 mt-3">We see no cloud here, so there’s nothing to fetch.</p>'}
      <label class="btn-main mt-4 inline-block cursor-pointer has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-white">Pick the files<input type="file" name="cloud-export" multiple class="sr-only"></label>
      <p class="text-xs text-slate-400 mt-3">They go to DiamondKube on this computer and nowhere else, and aren’t kept.${v.read ? ' <strong class="text-slate-200">What you see here includes your files.</strong>' : ''}</p></div></div></div>`;
}

// Sends the cloud's export to the server on your own computer. It isn't kept.
function readExport(files) {
  if (!files.length) return;
  run('Reading your files…', async () => {
    const r = await fetch('api/cloud-export', { method: 'POST', headers: { 'X-DiamondKube-Token': token }, body: new Blob([...files].flatMap(f => [f, '\n'])) }).catch(() => { throw new Error('The files couldn’t be read. Is the wizard still running in your terminal?'); });
    const v = await r.json();
    if (!r.ok) throw new Error(v.error);
    ask.cloud = v;
  });
}
