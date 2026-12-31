'use strict';

// Policies of Kyverno's old kind, which newer versions don't run any more: what each rule was, the new policy for it, and
// what that would refuse today. The program rewrites and tries them, and this only shows it. It sits under the checks of step 2.
const RETIRED_ACTIONS = {
  retiredReport: () => replaceOld('Turning them on, only to report…', { report: true }),
  retiredBlock: () => {
    const hit = pickedOld().filter(r => r.blocks).flatMap(r => r.new).flatMap(n => n.refused || []);
    if (hit.length && !confirm(`These can’t restart or update after this: ${[...new Set(hit)].join(', ')}. Turn them on anyway?`)) return;
    replaceOld('Turning them on…', {});
  },
  retiredUndo: () => replaceOld('Taking the new ones out…', { undo: true }),
  retiredSave: () => save('new-policies.yaml', newOnes(true).map(n => n.yaml).join('---\n')),
  retiredAll: () => { state.retired.off = state.retired.off.length ? [] : state.retired.rules.filter(r => r.new).map(r => r.id); render(); },
};

// The rules you picked, and their new policies.
const pickedOld = () => state.retired.rules.filter(r => r.new && !state.retired.off.includes(r.id));
const newOnes = picked => (picked ? pickedOld() : state.retired.rules.filter(r => r.new)).flatMap(r => r.new);

// Reads the old policies again. What you left out stays left out.
async function loadRetired() {
  const off = state.retired?.off || [];
  state.retired = { ...await call('retired', null, 'GET'), off };
}

// Asks for the change, and then looks at the checks again, because one of them is about this.
function replaceOld(doing, how) {
  run(doing, async () => {
    const off = state.retired.off;
    state.retired = { ...await call('retired', { ids: pickedOld().map(r => r.id), ...how }), off };
    state.checks = await call('check', null, 'GET');
  });
}

// You picked a rule, or left one out.
function retiredChanged(id, on) {
  state.retired.off = on ? state.retired.off.filter(x => x !== id) : [...state.retired.off, id];
  render();
  document.querySelector(`[name=retired-pick][data-key="${CSS.escape(id)}"]`)?.focus({ preventScroll: true });
}

// What a new policy would do, in a sentence.
function retiredEffect(n, blocks) {
  if (n.kind === 'PolicyException') return 'Lets in what the old exception let in.';
  if (n.name.endsWith('-debug')) return 'The same for containers that someone adds with kubectl debug.';
  const bad = n.refused || [], looked = n.looked ? `We tried it on ${count(n.looked, 'thing')} that ${n.looked === 1 ? 'is' : 'are'} here now.` : '';
  if (n.unseen) return `${looked} We can’t tell the rest, because ${n.unseen}.`.trim();
  return !n.looked ? 'There’s nothing here that it’s about.' : bad.length ? `${looked} ${blocks ? 'It would refuse' : 'It would report'} ${bad.join(', ')}.` : `${looked} All of them follow it.`;
}

// The part of step 2, under the checks.
function retiredView() {
  const r = state.retired;
  if (!r) return '';
  if (r.problem) return `<p class="panel p-4 mt-4 text-sm text-amber-200">${esc(r.problem)}</p>`;
  if (!r.rules.length) return '';
  const auto = r.rules.filter(x => x.new), hand = r.rules.filter(x => !x.new), picked = pickedOld(), here = picked.some(x => x.new.some(n => n.state === 'here'));
  const tools = [...new Set(r.rules.map(x => x.tool).filter(Boolean))];
  const code = (title, text) => `<div class="min-w-0"><div class="label mb-1">${title}</div><pre class="p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto max-h-80">${esc(text)}</pre></div>`;
  const mark = n => n.state === 'taken' ? chip('red', 'The name is taken') : n.state === 'here' ? (n.kind === 'PolicyException' || n.acts ? chip('green', 'On') : chip('cyan', 'Reports')) : chip('grey', 'Not here yet');
  const row = x => `<li class="py-3"><div class="flex items-start gap-3"><input type="checkbox" name="retired-pick" data-key="${esc(x.id)}" ${r.off.includes(x.id) ? '' : 'checked'} aria-label="Replace ${esc(x.policy)} ${esc(x.rule)}" class="mt-1 accent-cyan-400 w-4 h-4 shrink-0"><div class="min-w-0 grow">
      <div class="flex flex-wrap items-center gap-2"><span class="font-mono text-sm text-cyan-300 break-all">${esc(x.policy)}</span>${x.rule ? `<span class="text-sm text-slate-300 break-all">${esc(x.rule)}</span>` : ''}${mark(x.new[0])}${x.does === 'validate' ? `<span class="text-xs text-slate-400">${x.blocks ? 'Should block' : 'Only reported'}</span>` : ''}</div>
      ${x.new.map(n => `<p class="text-sm mt-1 break-words ${n.refused ? 'text-amber-200' : 'text-slate-400'}">${x.new.length > 1 ? `<span class="font-mono">${esc(n.name)}</span>: ` : ''}${esc(retiredEffect(n, x.blocks))}</p>`).join('')}
      ${(x.notes || []).map(t => `<p class="text-sm mt-1 text-slate-400">${esc(t)}</p>`).join('')}
      <details class="mt-2"><summary class="text-sm text-cyan-300 cursor-pointer">Old and new</summary><div class="grid lg:grid-cols-2 gap-3 mt-2">${code('Old', x.old)}${code('New', x.new.map(n => n.yaml).join('---\n'))}</div></details></div></div></li>`;
  const gone = r.dead && auto.length && !hand.length && newOnes().every(n => n.state === 'here');
  return `<div class="panel p-5 mt-6" id="retired"><div class="max-w-2xl"><h3 class="font-semibold">${r.dead ? 'Your old Kyverno policies don’t do anything any more' : 'Your old Kyverno policies stop working in Kyverno 1.20'}</h3>
      <p class="text-sm text-slate-400 mt-1">Kyverno 1.20 only runs policies of a new kind. We rewrote ${count(auto.length, 'rule')} of yours${hand.length ? `, and ${count(hand.length, 'needs', 'need')} your own hand` : ''}. A new one refuses the same things as the old one. If we can’t be sure of that, we don’t write it. The old ones stay until you delete them.</p></div>
    ${tools.length ? `<p class="mt-3 p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-sm text-amber-200">${esc(tools.join(' and '))} installed some of these. Download the new ones, and put them where the old ones come from.</p>` : ''}
    ${auto.length ? `<div class="flex flex-wrap gap-2 mt-4"><button data-do="retiredReport" ${picked.length ? '' : 'disabled'} class="btn-main">Turn on, only to report</button><button data-do="retiredBlock" ${picked.length ? '' : 'disabled'} class="btn-soft">Turn on as they were</button><button data-do="retiredSave" ${picked.length ? '' : 'disabled'} class="btn-soft">Download</button>${here ? '<button data-do="retiredUndo" class="btn-soft">Take the new ones out</button>' : ''}<button data-do="retiredAll" class="btn-soft">${r.off.length ? 'Pick all' : 'Pick none'}</button></div>
    <ul class="mt-3 divide-y divide-slate-800">${auto.map(row).join('')}</ul>` : ''}
    ${hand.length ? `<div class="mt-4 pt-4 border-t border-slate-800"><h4 class="font-semibold text-sm">These need your own hand</h4><ul class="mt-2 space-y-3">${hand.map(x => `<li class="text-sm"><span class="font-mono text-cyan-300 break-all">${esc(x.policy)}</span> <span class="text-slate-300 break-all">${esc(x.rule)}</span><span class="block text-slate-400 mt-0.5">${esc(x.why)}</span></li>`).join('')}</ul></div>` : ''}
    ${gone ? '<p class="mt-4 pt-4 border-t border-slate-800 text-sm text-slate-300">Every rule has a new one here. When you’re happy with them, delete the old policies.</p>' : ''}</div>`;
}
