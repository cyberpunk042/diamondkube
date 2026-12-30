'use strict';

// A setup from another cluster: what fits here, what you decide, and what isn't here. The program compares,
// and this only shows it. Nothing is used before you say so.
const MOVE_ACTIONS = {
  moveLike: d => lookAgain({ names: { ...state.moving.names, [d.i]: d.ns } }),
  moveUse: () => {
    const m = state.moving, left = m.moved.items.filter(i => !i.on).length;
    state.moving = null;
    state.file = { path: m.path, answers: m.moved.answers, left };
    useAnswers();
    render();
  },
  moveNot: () => { state.moving = null; render(); },
};

// Shows a setup that was just opened.
function startMove(path, moved) {
  state.moving = { path, moved, names: {}, picked: {} };
}

// Asks the program again, after you changed something. If it can't, the old answer stays.
function lookAgain(change) {
  run('Comparing…', async () => {
    const next = { ...state.moving, ...change };
    next.moved = await call('move', { names: next.names, picked: next.picked });
    state.moving = next;
  });
}

// What you picked: another name for a namespace, or an answer.
function moveChanged(e) {
  const m = state.moving, key = e.dataset.key;
  if (e.name === 'move-pick') return lookAgain({ picked: { ...m.picked, [key]: e.checked } });
  const names = { ...m.names, [key]: e.value };
  if (!e.value) delete names[key];
  lookAgain({ names });
}

// The panel in step 1.
function moveView() {
  if (!state.moving) return '';
  const { path, moved } = state.moving, of = s => moved.items.filter(i => i.state === s && !i.level);
  const levels = moved.items.filter(i => i.level && i.state === 'fits'), missing = moved.items.filter(i => i.state === 'missing');
  const on = moved.items.filter(i => i.on && !i.level).length;
  const part = (title, note, body) => `<div class="mt-5 pt-5 border-t border-slate-800"><h4 class="font-semibold text-sm">${title}</h4><p class="text-sm text-slate-400 mt-1">${note}</p>${body}</div>`;
  const list = l => `<ul class="mt-3 space-y-2.5">${l.join('')}</ul>`;
  const pick = i => `<li><label class="flex items-start gap-3 cursor-pointer"><input type="checkbox" name="move-pick" data-key="${esc(i.id)}" ${i.on ? 'checked' : ''} class="mt-0.5 accent-cyan-400 w-4 h-4 shrink-0"><span class="min-w-0"><span class="block text-sm text-slate-200 break-words">${esc(i.text)}</span>${i.why ? `<span class="block text-sm text-slate-400 mt-0.5">${esc(i.why)}</span>` : ''}</span></label></li>`;
  const space = s => `<li class="flex flex-wrap items-center gap-x-3 gap-y-2"><label class="flex flex-wrap items-center gap-3 text-sm"><span class="font-mono text-cyan-300 break-all">${esc(s.name)}</span><span class="text-slate-400">is called</span>
      <select name="move-as" data-key="${esc(s.name)}" class="p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-slate-100 max-w-full"><option value="">Not here. Leave it out</option>${moved.here.map(n => `<option ${n === s.as ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select></label>
      ${s.like && !s.as ? `<button data-do="moveLike" data-i="${esc(s.name)}" data-ns="${esc(s.like)}" class="btn-soft !py-1.5 !text-xs">Use ${esc(s.like)}</button><span class="text-xs text-slate-400">${esc(s.why)}</span>` : ''}</li>`;
  return `<div class="panel p-5 mb-6" id="moving"><div class="flex flex-wrap items-start justify-between gap-4"><div class="max-w-xl"><h3 class="font-semibold">This setup is from another cluster</h3>
      <p class="text-sm text-slate-400 mt-1">We compared <span class="font-mono break-all">${esc(path)}</span> with what’s here. Nothing was changed. After this, the preview shows what it would do here.</p></div>
      <div class="flex flex-wrap gap-2"><button data-do="moveNot" class="btn-soft">Don’t use it</button><button data-do="moveUse" class="btn-main">Use what’s on</button></div></div>
    <dl class="mt-4 grid sm:grid-cols-2 gap-x-6 gap-y-1.5 text-sm">${levels.map(i => { const [k, ...v] = i.text.split(': '); return `<div class="flex justify-between gap-3"><dt class="text-slate-400">${esc(k)}</dt><dd class="text-slate-200 text-right break-words min-w-0">${esc(v.join(': '))}</dd></div>`; }).join('')}</dl>
    ${moved.spaces.length ? part('Do these have another name here?', 'Everything that names them then follows. Only match them if it’s really the same thing, because the setup also opens connections.', list(moved.spaces.map(space))) : ''}
    ${of('ask').length ? part('You decide', 'These could work here, but they’re often different for each cluster. So they’re off until you turn them on.', list(of('ask').map(pick))) : ''}
    ${of('fits').length ? part('Fits here', `${count(on, 'answer is', 'answers are')} on. Turn off what you don’t want here.`, list(of('fits').map(pick))) : ''}
    ${missing.length ? part('Left out', 'We never make a rule for something that isn’t here. Whoever creates it later would get what the rule opens.', list(missing.map(i => `<li class="text-sm"><span class="text-slate-300 break-words">${esc(i.text)}</span><span class="block text-slate-400 mt-0.5 break-words">${esc(i.why)}</span></li>`))) : ''}
    ${moved.new.length ? part('New here', 'The setup knew nothing about these namespaces. They get the same protection, and step 4 shows what it does to them.', `<p class="mt-2 text-sm font-mono text-cyan-300 break-words">${esc(moved.new.join(', '))}</p>`) : ''}</div>`;
}
