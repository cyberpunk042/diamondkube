'use strict';

// What the cluster's network reported over some days, next to what the apps' settings say.
const learn = { seen: null, problem: '' };

// Fetches what was learned so far. The preview doesn't need it, so an error is only shown here.
const loadLearned = async () => {
  if (!linkable()) return;
  learn.problem = '';
  try { learn.seen = await call('learned', null, 'GET'); } catch (e) { learn.seen = null; learn.problem = e.message; } // the preview works without it
};

// Hours in words that fit.
const span = h => h < 1 / 60 ? 'less than a minute' : h < 1 ? count(Math.round(h * 60), 'minute') : h < 48 ? count(Math.round(h), 'hour') : count(Math.round(h / 24), 'day');
const since = t => { const h = (Date.now() - new Date(t)) / 36e5; return h < 1 / 30 ? 'just now' : span(h) + ' ago'; };
const terminal = s => `<pre class="mt-3 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap">${esc(s)}</pre>`;

// The panel on step 4: start to learn, see how it goes, or look at the results.
function learned() {
  if (!linkable()) return '';
  const s = learn.seen, on = s && (s.installed || s.since), start = s && s.network === 'Cilium' && !s.why;
  return `<div class="panel p-5 mb-5" id="learn"><div class="flex flex-wrap items-start justify-between gap-3"><div class="max-w-xl"><h3 class="font-semibold">Learn from real traffic</h3>
    <p class="text-sm text-slate-400 mt-1">Settings don’t show everything, such as an address in a Secret. So listen to your network for some days, until every job has run at least once. We only note who connects to whom, never what they say.</p></div>
    <span class="flex flex-wrap gap-2">${on ? '<button data-do="learnAgain" class="btn-soft">Look again</button>' : ''}${s?.installed ? '<button data-do="learnStop" class="btn-soft">Stop learning</button>' : start ? `<button data-do="learnStart" class="${s.since ? 'btn-soft' : 'btn-main'}">${s.since ? 'Go on learning' : 'Start learning'}</button>` : ''}
      ${s?.since && !s.installed && start ? '<button data-do="learnForget" class="btn-soft">Forget it</button>' : ''}</span></div>
    ${learn.problem ? `<p class="text-sm text-amber-200 mt-3">We couldn’t read what was learned. ${esc(learn.problem)}</p>` : ''}
    ${!s ? '' : s.why ? `<p class="text-sm text-slate-300 mt-3">${esc(s.why)}${s.command ? ' Turn it on with:' : ''}</p>${s.command ? terminal(s.command) : ''}`
      : s.here ? `<p class="text-sm text-slate-300 mt-3">Calico only remembers the last hour, and lets no other program in the cluster read it. So this runs on your computer. Start it next to your saved setup, and leave it on:</p>${terminal('diamondkube learn')}`
      : !on ? '<p class="text-sm text-slate-400 mt-3">This puts a small program in your cluster. It listens to Cilium’s Hubble Relay. It can’t read anything in Kubernetes, except its own notes.</p>' : ''}
    ${s?.problem ? `<p class="text-sm text-rose-300 mt-3">${esc(s.problem)}</p>` : s?.installed && !s.since ? '<p class="text-sm text-slate-300 mt-3">It’s starting. Its first notes come within two minutes.</p>' : ''}
    ${s?.since ? results(s) : ''}</div>`;
}

// Connections and places that no rule allows yet. You decide about each one.
function results(s) {
  const fresh = s.links.filter(l => !isAllowed(l)), odd = fresh.filter(l => l.refused), quiet = s.heard < 24;
  const allowed = x => [x.site, ...(x.names || [])].some(v => sitesAt(x.app).includes(v)), places = s.places.filter(x => !allowed(x));
  const times = l => `${l.refused ? '<span class="text-amber-200">Refused.</span> ' : ''}${l.days > 1 ? `Seen on ${l.days} days, last ${since(l.last)}.` : `Seen ${since(l.last)}.`}${l.why ? ' ' + esc(l.why) : ''}`;
  const button = (l, port, text) => `<button data-do="link" data-from="${esc(l.from)}" data-to="${esc(l.to)}" data-port="${port}" data-seen="1" class="btn-soft !py-1.5">${text}</button>`;
  const row = l => `<li class="py-2.5"><div class="flex flex-wrap items-center justify-between gap-2"><span class="text-sm min-w-0 break-words text-slate-100">${esc(appOf(l.from))} → ${esc(appOf(l.to))}${l.port ? `, port ${l.port}` : ''}</span>
      <span class="flex flex-wrap gap-2">${l.port ? button(l, l.port, 'Allow it') : (l.ports || []).map(p => button(l, p, `Allow port ${p}`)).join('')}</span></div>
      <p class="text-sm text-slate-400 mt-1">${times(l)}${l.ports ? l.port ? ' It goes through Istio’s mesh, which hides the port. This is the only one that the app names.' : l.ports.length ? ' It goes through Istio’s mesh, which hides the port. Pick the right one.' : ' It goes through Istio’s mesh, which hides the port, and the app names none. Open it above, with the port.' : ''}</p></li>`;
  const list = (title, l, more = '') => l.length ? `<h4 class="label mt-5">${title}</h4><ul class="divide-y divide-slate-800">${l.join('')}</ul>${more}` : '';
  const fold = (title, l, text) => l.length ? `<details class="mt-3 group"><summary class="cursor-pointer text-sm text-slate-300">${title}</summary><p class="text-sm text-slate-400 mt-2">${text}</p><ul class="mt-2 text-sm text-slate-300 list-disc pl-5">${l.map(x => `<li class="break-words">${x}</li>`).join('')}</ul></details>` : '';
  const sure = fresh.filter(l => l.port && !l.refused);
  return `<div class="mt-4 p-4 rounded-lg bg-obsidian-900 border border-slate-800"><p class="text-sm text-slate-100">Listened for ${span(s.heard)}, since ${new Date(s.since).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}. Last heard something ${since(s.until)}.</p>
      ${s.missed > 1 / 60 ? `<p class="text-sm text-amber-200 mt-1">In between, nobody listened for ${span(s.missed)}.</p>` : ''}
      ${s.deaf > 1 / 60 ? `<p class="text-sm text-amber-200 mt-1">For ${span(s.deaf)}, at least one node didn’t answer.</p>` : ''}
      ${s.lost > 100 ? `<p class="text-sm text-amber-200 mt-1">Your network was too busy to write down ${s.lost.toLocaleString()} reports, so something rare may be missing.</p>` : ''}
      ${s.full ? '<p class="text-sm text-amber-200 mt-1">There was more than fits in its notes, so this isn’t complete.</p>' : ''}
      ${quiet ? '<p class="text-sm text-slate-400 mt-1">That’s short. Something that happens once a day may still be missing.</p>' : ''}
      ${s.notRun.length ? `<p class="text-sm text-amber-200 mt-1">${s.notRun.length === 1 ? 'This job hasn’t' : 'These jobs haven’t'} finished a run while it listened: ${s.notRun.map(j => `${esc(appOf(j.app))} (<span class="font-mono">${esc(j.schedule)}</span>)`).join(', ')}.</p>` : ''}</div>
    <p class="text-sm text-slate-300 mt-4">${s.known ? `Your settings already explain ${count(s.known, 'connection')}. ` : ''}${s.links.length || s.places.length ? '' : 'It heard nothing that your settings don’t show.'}${s.links.length && !fresh.length ? 'You allowed all the others that it heard between your apps.' : ''}</p>
    ${list('Heard, and not in any setting', fresh.map(row), `<p class="text-sm text-amber-200 mt-1">Allow only what you recognise. A connection that surprises you could be an attacker’s.${odd.length ? ' That’s even more likely for one that was refused.' : ''}</p>
      ${sure.length > 2 ? `<button data-do="learnAll" class="btn-soft mt-3">Allow all ${sure.length}${fresh.some(l => l.refused) ? ' that weren’t refused' : ''}</button>` : ''}`)}
    ${denies() ? list('Heard, to places outside', places.slice(0, 60).map(x => `<li class="py-2.5 text-sm"><span class="text-slate-100">${esc(appOf(x.app))}</span><span class="flex flex-wrap gap-2 mt-2">${(state.plan.byName ? x.names || [] : []).concat(x.site).map(v => siteButton(x.app, v, false)).join('')}</span><p class="text-slate-400 mt-1">${times(x)}${x.names?.length && !state.plan.byName ? ` It’s ${esc(x.names.join(' or '))}.` : ''}</p></li>`),
      `${places.length > 60 ? `<p class="text-sm text-slate-400 mt-1">And ${places.length - 60} more.</p>` : ''}<p class="text-sm text-slate-400 mt-1">Large websites change their addresses often.${state.plan.byName ? ' For those, allow the name instead.' : ''}</p>`) : ''}
    ${s.vague.length ? `<p class="text-sm text-slate-300 mt-4">Also connects to places outside: ${esc(s.vague.map(appOf).join(', '))}. ${s.here ? 'Calico doesn’t say which.' : 'There were too many to list.'}</p>` : ''}
    ${fold(`In your settings, but not heard (${s.unused.length})`, s.unused.map(l => `${esc(appOf(l.from))} → ${esc(appOf(l.to))}. <span class="text-slate-400">${esc(l.why)}</span>`), 'These stay open. If nobody uses one, take it out of that app’s settings, and it closes the next time you apply.')}
    ${fold(`Apps that it heard nothing of (${s.silent.length})`, s.silent.map(a => esc(appOf(a))), 'We can’t say what these need. Perhaps nobody used them yet.')}
    ${fold(`Heard, but we can’t open it yet (${s.other.length})`, s.other.map(esc), 'Our rules for single connections are only about TCP, and only between your own apps. If one of these matters, don’t close that namespace yet.')}`;
}

const learnDo = (message, path, body) => run(message, async () => { learn.seen = await call(path, body); });

const LEARN_ACTIONS = {
  learnAgain: () => run('Reading what it learned…', loadLearned),
  learnStart: () => run('Starting to learn…', async () => {
    learn.seen = await call('learn', {});
    for (let i = 0; i < 45 && !learn.seen?.since && !learn.seen?.problem; i++) { await new Promise(r => setTimeout(r, 2000)); await loadLearned(); }
  }),
  learnStop: () => learnDo('Stopping…', 'learn-stop', { forget: false }),
  learnForget: () => confirm('Forget everything that it learned?') && learnDo('Forgetting…', 'learn-stop', { forget: true }),
  learnAll: () => {
    const l = learn.seen.links.filter(x => x.port && !x.refused && !isAllowed(x));
    if (confirm(`Allow ${l.length} connections? Only do this if you recognise each one.`)) setLinks([...(state.choices.links || []), ...l.map(({ from, to, port }) => ({ from, to, port, seen: true }))]);
  },
};
