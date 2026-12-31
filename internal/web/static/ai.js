'use strict';

// The answer to "What could your AI do?": the apps with AI in them, and the three things that are dangerous together.

const ROLE_TEXT = {
  'Model server': 'It runs a model. It does nothing by itself, so what counts is who can use it.',
  'AI gateway': 'It passes questions on to models. It does nothing by itself.',
};

// One of the three things, with what we saw of it.
function aiThing(title, l, none) {
  return `<div class="p-4 rounded-xl border min-w-0 ${l.length ? 'border-amber-500/40 bg-amber-500/5' : 'border-slate-800'}"><h4 class="text-sm font-semibold ${l.length ? 'text-amber-200' : 'text-slate-300'}">${title}</h4>
    ${l.length ? `<ul class="mt-2 space-y-1.5">${l.map(x => `<li class="text-sm text-slate-200 break-words">${esc(x)}.</li>`).join('')}</ul>` : `<p class="mt-2 text-sm text-slate-400">${none}</p>`}</div>`;
}

// One app with AI in it, and what should change.
function aiCard(a) {
  const mark = a.problems.some(p => p.serious) ? chip('red', 'Change this') : a.problems.length ? chip('amber', 'Look at this') : chip('green', 'Nothing we see');
  return `<li class="panel p-5"><div class="flex flex-wrap items-center justify-between gap-2"><div class="flex flex-wrap items-center gap-2 min-w-0"><span class="font-mono text-cyan-300 break-all">${esc(a.name)}</span><span class="text-xs text-slate-400">${esc(a.kind)} in ${esc(a.namespace)}</span>${chip('grey', a.role)}${a.product && a.product !== a.role ? chip('grey', a.product) : ''}</div>${mark}</div>
    ${a.uses.length ? `<p class="text-sm text-slate-300 mt-2 break-words">Uses ${esc(a.uses.join(', '))}.</p>` : ''}
    ${a.judged ? `<div class="grid grid-cols-1 md:grid-cols-3 gap-3 mt-4">${aiThing('1. It can get at something private', a.private, 'Nothing that we see.')}${aiThing('2. A stranger’s text can reach it', a.strange, 'No way that we see. We can’t tell which mails, tickets or documents it reads.')}${aiThing('3. It can send something out', a.out, 'No. Its way out is closed.')}</div>` : `<p class="text-sm text-slate-400 mt-2">${ROLE_TEXT[a.role] || ''}</p>`}
    ${a.problems.length ? `<ul class="mt-4 space-y-3">${a.problems.map(p => `<li class="flex gap-2.5 text-sm"><span class="font-bold w-3 shrink-0 text-center ${p.serious ? 'text-rose-400' : 'text-amber-300'}" aria-hidden="true">${p.serious ? '✕' : '!'}</span><div class="min-w-0"><p class="text-slate-100 break-words">${esc(p.text)}</p><p class="text-slate-400 mt-0.5 break-words">${esc(p.fix)}</p></div></li>`).join('')}</ul>` : ''}</li>`;
}

// Every app with AI in it, the worst first.
function aiView() {
  const v = ask.ai;
  if (!v) return '';
  const weight = a => 10 * a.problems.filter(p => p.serious).length + a.problems.length;
  const l = v.apps.toSorted((a, b) => weight(b) - weight(a)), judged = l.some(a => a.judged);
  const sandbox = !v.operator ? '' : v.kept ? box('emerald', 'Agent Sandbox runs here, and the rules keep its code in a real sandbox.')
    : box('amber', v.sandboxes.length ? 'Agent Sandbox runs here, but nothing makes sure that its code runs in a real sandbox. Step 3 of the wizard has a rule for that.' : 'Agent Sandbox runs here, but your nodes have no real sandbox, such as gVisor or Kata Containers. So code from an agent runs like in any other container.');
  return `<p class="text-sm text-slate-300 max-w-3xl mb-5">An ordinary app only does what its makers wrote. An agent also does what a text tells it to, and that text can come from a stranger: a web page, a ticket, a mail. No rule can tell a good text from a bad one. So look at what it <em>could</em> do.</p>${sandbox}
    ${l.length ? `${judged ? box('cyan', 'Three things are dangerous together: something private, a stranger’s text, and a way out. Take away one, and a trick leads nowhere.') : ''}<ul class="space-y-4">${l.map(aiCard).join('')}</ul>` : '<p class="text-sm text-slate-300">We see no app with AI in it. We recognise them by their images, by what installed them, and by the AI services in their settings.</p>'}
    ${l.some(a => a.problems.length) ? '<button data-do="askGo" data-i="wizard" class="btn-main mt-5">Close what they don’t need</button>' : ''}
    ${l[0]?.unsure.length ? `<ul class="mt-5 space-y-1 text-xs text-slate-400">${[...new Set(l.flatMap(a => a.unsure))].map(u => `<li>${esc(u)}</li>`).join('')}</ul>` : ''}`;
}

// The question of step 3 about code from agents. It's only there if something like that runs here, or was chosen before.
function sandboxQuestion(group) {
  const o = state.overview, on = state.choices.sandboxes?.length > 0;
  if (!o.agents && !on) return '';
  const have = on ? state.choices.sandboxes : o.sandboxes;
  return group('sandboxes', 'Where may code from AI agents run?', [
    ['Off', 'Anywhere', 'Code that Agent Sandbox starts runs like any other app.'],
    ['On', 'Only in a sandbox', `Refuses such a pod without a real sandbox${have.length ? ` (${esc(have.join(', '))})` : ''}, or with Kubernetes credentials.`]], !have.length, on ? 'On' : 'Off')
    + (have.length ? '' : '<p class="text-sm text-slate-400 -mt-4 mb-7">Your nodes have no real sandbox yet. Install gVisor or Kata Containers, and make a RuntimeClass for it.</p>');
}
