'use strict';

// All your clusters side by side, the weakest first. It only asks them when you say so.
const FLEET_ACTIONS = {
  fleet: () => run('Looking at your clusters…', async () => { state.fleet = await call('fleet', { contexts: state.contexts.names }); }),
};

const DOTS = ['bg-rose-500/15 text-rose-300 border-rose-500/30', 'bg-amber-500/15 text-amber-300 border-amber-500/30', 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30', 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'];

// The card on the home screen. It only shows if your kubeconfig has several contexts.
function fleetCard() {
  const c = state.contexts, l = state.fleet;
  if (!c || c.names.length < 2) return '';
  return `<div class="panel p-5 mt-5" id="fleet"><div class="flex flex-wrap items-center justify-between gap-3"><div class="min-w-0 flex-1"><h3 class="font-bold text-lg">All your clusters</h3>
      <p class="text-sm text-slate-400 mt-1">${l ? 'The weakest comes first, because an attacker picks that one too.' : `Your kubeconfig has ${c.names.length} contexts: ${esc(c.names.slice(0, 8).join(', '))}${c.names.length > 8 ? ` and ${c.names.length - 8} more` : ''}. This signs in to each of them and only reads.`}</p></div>
      <button data-do="fleet" class="btn-soft">${l ? 'Look again' : 'Look at all of them'}</button></div>
    ${l ? `<ul class="mt-4 divide-y divide-slate-800">${l.map(fleetRow).join('')}</ul>
      <p class="text-sm text-slate-400 mt-3">To open another one, stop DiamondKube and start it with <code class="font-mono text-cyan-200">-context</code> and its name.</p>` : ''}</div>`;
}

// One cluster: its level, each side, and what to do first.
function fleetRow(s) {
  const here = s.context === state.contexts.here || s.also?.includes(state.contexts.here);
  if (s.problem) return `<li class="py-4"><div class="flex flex-wrap items-center gap-2"><span class="font-semibold text-slate-100 break-all">${esc(s.context)}</span>${chip('grey', 'Not known')}</div><p class="text-sm text-slate-300 mt-1 break-words">${esc(s.problem)}</p></li>`;
  return `<li class="py-4"><div class="flex flex-wrap items-center gap-2"><span class="font-semibold text-slate-100 break-all">${esc(s.context)}</span>${chip(color(s), LEVELS[s.level])}${here ? chip('grey', 'This one') : ''}</div>
    <p class="text-sm text-slate-400 mt-1">${esc(s.version)}, ${count(s.apps, 'app')}${s.gaps ? `, ${s.gaps} to do before production` : ''}${s.also ? `. Also called ${esc(s.also.join(', '))}` : ''}</p>
    <ul class="flex flex-wrap gap-1.5 mt-3">${s.sides.map(x => `<li class="px-2 py-1 rounded-md border text-xs ${x.unknown ? CHIP.grey : DOTS[x.level]}">${esc(x.title)}: ${x.unknown ? 'unknown' : LEVELS[x.level].toLowerCase()}</li>`).join('')}</ul>
    ${s.first ? `<p class="text-sm text-slate-200 mt-3 break-words"><span class="font-semibold">First:</span> ${esc(s.first)}</p>` : ''}</li>`;
}
