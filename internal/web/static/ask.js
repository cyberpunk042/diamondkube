'use strict';

// The page where you ask. DiamondKube answers the first two kinds of questions itself. Only the last
// one can use a language model, and only after you set one up.

const TABS = { reach: 'What could an attacker reach?', paths: 'How would an attack go on?', refused: 'Why was it refused?', rights: 'What may apps do?', cloud: 'What may they do in your cloud?', ai: 'What could your AI do?', talk: 'In your own words' };
const PROVIDERS = {
  local: ['A model on your computer', 'With Ollama, llama.cpp or a similar program. Nothing leaves your computer.', 'http://localhost:11434/v1'],
  claude: ['Claude', 'Made by Anthropic. Your facts go to them over the internet. For some models, they keep what you send for 30 days.', ''],
  openai: ['Another service', 'Any service with an API in the style of OpenAI.', ''],
};
const PLACES = { refused: 'See what was refused', reach: 'See what an attacker could reach', paths: 'See how an attack would go on', rights: 'See what apps may do', cloud: 'See what they may do in your cloud', ai: 'See what your AI could do', wizard: 'Open the wizard' };

const ask = {
  tab: 'reach', reach: null, paths: null, from: '', path: 0, app: '', refused: null, rights: null, cloud: null, ai: null, pasted: '', why: null,
  // The key is only kept until it's sent.
  kind: 'local', url: { ...Object.fromEntries(Object.entries(PROVIDERS).map(([k, v]) => [k, v[2]])) }, key: '', hide: false, models: null, model: '',
  set: null, facts: null, seen: false, look: false, draft: '', talk: [], stop: null,
};

const appKey = a => `${a.namespace}/${a.kind}/${a.name}`;
const settings = () => ({ kind: ask.kind === 'claude' ? 'claude' : 'openai', url: ask.url[ask.kind], model: ask.model, key: ask.key, hide: ask.hide });

const ASK_LOAD = {
  reach: async () => {
    ask.reach = await call('reach', null, 'GET');
    ask.reach.sort((a, b) => !a.outside - !b.outside || appKey(a).localeCompare(appKey(b)));
    if (!ask.reach.some(a => appKey(a) === ask.app)) ask.app = ask.reach[0] ? appKey(ask.reach[0]) : '';
  },
  paths: async () => { ask.path = 0; ask.paths = await call('paths' + (ask.from ? '?from=' + encodeURIComponent(ask.from) : ''), null, 'GET'); },
  rights: async () => { rights.audited = null; ask.rights = await call('rights', null, 'GET'); },
  cloud: async () => { ask.cloud = await call('cloud', null, 'GET'); },
  ai: async () => { ask.ai = await call('ai', null, 'GET'); },
  refused: async () => { ask.refused = await call('refused', null, 'GET'); },
  talk: async () => { ask.set = await call('assistant', null, 'GET'); if (!ask.set) ask.facts = null; },
};

// Opens one of the seven questions, and reads the cluster if it has to.
function openAsk(tab, fresh) {
  if (state.busy) return;
  state.step = 0; state.holes = null; state.asks = true; state.error = ''; ask.tab = tab;
  scrollTo(0, 0);
  if (fresh || tab === 'talk' || !ask[tab]) run('Reading your cluster…', ASK_LOAD[tab]); else render();
}

// Reads the cluster, and shows what a question would send.
async function newFacts() {
  ask.facts = null; ask.seen = false; ask.talk = [];
  ask.facts = await call('assistant-facts', {});
}

// Sends your question, and shows the answer while it's written. If it fails, you get your question back.
async function sendQuestion() {
  const q = ask.draft.trim(), t = { q, a: '', see: [] };
  if (!q) return void document.querySelector('[name=ask-draft]').focus();
  await run(ask.kind === 'local' ? 'Waiting for the answer. A model on your own computer can take minutes.' : 'Waiting for the answer…', async () => {
    const stop = ask.stop = new AbortController();
    ask.talk.push(t); ask.draft = ''; render();
    let end;
    try {
      const r = await request('ask', { question: q, digest: ask.facts.digest }, 'POST', stop.signal);
      if (!r.ok) throw new Error((await r.json()).error);
      end = await lines(r, e => { t.a += e.text; render(); }, true);
      if (!end) throw new Error('The connection was lost.');
      if (end.unseen) { ask.facts = null; ask.seen = false; }
      if (end.error) throw new Error(end.error);
    } catch (e) {
      if (stop.signal.aborted && t.a) return void (t.cut = true);
      ask.talk = ask.talk.filter(x => x !== t); ask.draft = q;
      if (!stop.signal.aborted) throw e;
      return;
    } finally { ask.stop = null; }
    Object.assign(t, { see: end.see, cut: end.cut });
  });
  document.querySelector('[name=ask-draft]')?.focus({ preventScroll: true });
}

const ASK_ACTIONS = {
  asks: d => openAsk(d.i || ask.tab),
  askFresh: () => openAsk(ask.tab, true),
  askWhy: () => run('Reading the message…', async () => { ask.why = await call('why', { said: ask.pasted }); }),
  askModels: () => run('Asking which models there are…', async () => {
    ask.models = null;
    ask.models = (await call('assistant-models', settings())).models;
    if (!ask.models.length) throw new Error('This service has no models yet. With Ollama, get one first: ollama pull, and the name of a model.');
    ask.model = ask.models.includes(ask.model) ? ask.model : (ask.kind === 'claude' && ask.models.find(m => m.includes('opus'))) || ask.models[0];
  }),
  askSet: () => run('Reading your cluster…', async () => { ask.set = await call('assistant', settings()); ask.key = ''; await newFacts(); }),
  askFacts: () => run('Reading your cluster…', newFacts),
  askSeen: () => { ask.seen = true; ask.look = false; render(); document.querySelector('[name=ask-draft]').focus(); },
  askLook: () => { ask.look = !ask.look; render(); },
  askStop: () => run('Forgetting…', async () => { await call('assistant-forget', {}); Object.assign(ask, { set: null, facts: null, seen: false, talk: [], key: '', models: null, draft: '' }); }),
  askSend: () => sendQuestion(),
  askAbort: () => ask.stop?.abort(),
  askThis: d => { ask.draft = d.i; render(); document.querySelector('[name=ask-draft]').focus(); },
  askAll: () => {
    const r = ask.reach.find(a => appKey(a) === ask.app);
    run('Reading your cluster…', async () => { r.apps = await call('reach-of?app=' + encodeURIComponent(appKey(r)), null, 'GET'); });
  },
  pathPick: d => { ask.path = +d.i; render(); },
  askGo: d => {
    if (d.i === 'wizard') { state.asks = false; return go(1); }
    if (ASK_LOAD[d.i]) return openAsk(d.i);
    state.asks = false; state.facet = d.i; go(0);
  },
};

// A coloured box for one message. It escapes the text, so give it plain text.
const box = (color, text) => `<p class="mb-5 p-4 rounded-xl bg-${color}-500/10 border border-${color}-500/30 text-sm text-${color}-200 break-words">${esc(text)}</p>`;
const field = 'w-full px-3 py-2 rounded-lg bg-obsidian-900 border border-slate-700 text-sm text-slate-100';

// What one app reaches, if an attacker gets into it.
function reachView() {
  const l = ask.reach;
  if (!l) return '';
  const r = l.find(a => appKey(a) === ask.app);
  if (!r) return '<p class="text-sm text-slate-300">There are no apps in this cluster yet.</p>';
  const net = { all: ['Anything', 'It can send your data anywhere', 'text-rose-300'], some: ['Some places', 'Only what a rule allows', 'text-amber-300'], none: ['Nothing', 'Your data can’t leave this way', 'text-emerald-300'] }[r.internet];
  const kube = r.kubernetes.length ? ['Dangerous', count(r.kubernetes.length, 'thing') + ' an attacker wants', 'text-rose-300'] : r.token ? ['Little', 'It has credentials, but they allow nothing dangerous we know', 'text-amber-300'] : ['Nothing', 'It has no credentials', 'text-emerald-300'];
  const items = (title, l, mark) => l.length ? `<div class="panel p-5 min-w-0"><h3 class="label">${title}</h3><ul class="mt-2 space-y-2">${l.map(x => `<li class="flex gap-2.5 text-sm text-slate-200"><span class="font-bold w-3 shrink-0 text-center ${MARK[mark][0]}" role="img" aria-label="${MARK[mark][2]}">${MARK[mark][1]}</span><span class="min-w-0 break-words">${esc(x)}</span></li>`).join('')}</ul></div>` : '';
  const helps = [...(r.secrets ? [`It gets ${count(r.secrets, 'secret')}, so an attacker has ${r.secrets === 1 ? 'it' : 'those'} too`] : []), ...r.helps, ...(r.cloud ? ['On a cloud, it can ask for the cloud’s credentials'] : [])];
  return `<label class="block max-w-xl"><span class="label">If someone breaks into this app</span><select name="ask-app" class="${field} mt-2">${l.map(a => `<option value="${esc(appKey(a))}" ${a === r ? 'selected' : ''}>${esc(`${a.name} (${a.kind} in ${a.namespace})`)}${a.outside ? ', reachable from outside' : ''}</option>`).join('')}</select></label>
    <div class="mt-5">${r.node ? box('rose', r.node) : ''}</div>
    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
      ${tile('A way in from outside', r.outside ? 'Yes' : 'None we see', r.outside || 'We look at services and web routes', r.outside ? 'text-amber-300' : 'text-emerald-300')}
      ${tile('Other apps it can connect to', `${r.count} of ${r.of}`, r.count === r.of && r.of ? 'Nothing stands in between' : r.apps.length ? 'Listed below' : 'It’s on its own', !r.of || !r.apps.length ? 'text-emerald-300' : r.count === r.of ? 'text-rose-300' : 'text-amber-300')}
      ${tile('Outside the cluster', ...net)}${tile('In Kubernetes itself', ...kube)}</div>
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4">${items('An attacker could also, with its credentials', r.kubernetes, 'gap')}${items('What helps an attacker', helps, 'gap')}${items('What holds an attacker back', r.stops, 'good')}
      ${r.apps.length ? `<div class="panel p-5 min-w-0"><h3 class="label">Apps it can connect to</h3><ul class="mt-2 divide-y divide-slate-800 max-h-80 overflow-auto" tabindex="0">${r.apps.map(a => `<li class="py-2 flex flex-wrap justify-between gap-2 text-sm"><span class="min-w-0 break-all">${esc(a.name)} <span class="text-slate-400">in ${esc(a.namespace)}</span></span><span class="font-mono text-xs text-slate-300">${esc(a.ports)}</span></li>`).join('')}</ul>${r.count > r.apps.length ? `<button data-do="askAll" class="btn-soft mt-3">Show all ${r.count}</button>` : ''}</div>` : ''}</div>
    ${r.internet !== 'none' || r.count === r.of && r.of ? '<button data-do="askGo" data-i="wizard" class="btn-main mt-5">Close what it doesn’t need</button>' : ''}
    <ul class="mt-5 space-y-1 text-xs text-slate-400">${r.unsure.map(u => `<li>${esc(u)}</li>`).join('')}</ul>`;
}

// What was refused lately, and what to do about it. You can also paste a message.
function refusedView() {
  const l = ask.refused;
  if (!l) return '';
  const reasons = (by, rs) => `<p class="text-sm text-slate-300 mt-1">Refused by: ${esc(by)}.</p>${rs.map(x => `<div class="mt-3 pl-3 border-l-2 border-slate-700"><p class="text-sm font-semibold">${esc(x.title)}</p>${x.why ? `<p class="text-sm text-slate-400">${esc(x.why)}</p>` : ''}${x.fix ? `<p class="text-sm text-emerald-200 mt-1"><span class="font-semibold">Fix:</span> ${esc(x.fix)}</p>` : ''}</div>`).join('')}${rs.length ? '' : '<p class="text-sm text-slate-400 mt-1">We don’t know this rule, so read the cluster’s own words.</p>'}`;
  const w = ask.why;
  return `<div class="grid grid-cols-1 lg:grid-cols-5 gap-5"><div class="lg:col-span-3 min-w-0"><h3 class="label mb-2">What we see in your cluster</h3>
      ${l.map(r => `<div class="panel p-5 mb-3"><div class="flex flex-wrap items-center justify-between gap-2"><h4 class="font-mono font-bold break-all">${esc(r.name)}</h4>${r.now ? chip('red', 'Still can’t start') : chip('grey', new Date(r.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }))}</div>
        <p class="text-xs text-slate-400">${esc(r.kind)} in ${esc(r.namespace)}</p>${reasons(r.by, r.reasons)}
        <details class="mt-3"><summary class="text-xs text-slate-400 cursor-pointer">The cluster’s own words</summary><p class="mt-2 text-xs font-mono text-slate-300 break-words">${esc(r.said)}</p></details></div>`).join('')
      || '<div class="panel p-5"><p class="text-sm text-slate-300">Nothing was refused. Clusters only remember this for a while, usually an hour.</p></div>'}</div>
    <div class="lg:col-span-2 min-w-0"><label class="block"><span class="label">Or paste the message you got</span><textarea name="ask-pasted" rows="6" maxlength="20000" class="${field} mt-2 font-mono !text-xs">${esc(ask.pasted)}</textarea></label>
      <button data-do="askWhy" class="btn-soft mt-2">Explain it</button>
      ${w ? `<div class="panel p-5 mt-4" id="why">${w.by ? reasons(w.by, w.reasons) : '<p class="text-sm text-slate-300">That doesn’t look like a refusal. Paste the whole message, also the part that says who denied it.</p>'}</div>` : ''}</div></div>`;
}

// Exactly what would be sent to a language model, before anything is.
function factsView() {
  const f = ask.facts;
  return `<dl class="text-sm grid grid-cols-[auto,1fr] gap-x-4 gap-y-1"><dt class="text-slate-400">Goes to</dt><dd class="break-words min-w-0">${esc(f.where)}</dd><dt class="text-slate-400">Model</dt><dd class="font-mono break-all">${esc(f.model)}</dd>
      <dt class="text-slate-400">Names</dt><dd>${f.hidden ? `Hidden. ${count(f.hidden, 'name')} became numbers. You see the real ones in the answers.` : 'Sent as they are'}</dd></dl>
    <h4 class="label mt-5">The facts, exactly as they’re sent</h4><pre id="facts" tabindex="0" class="mt-2 p-4 max-h-96 overflow-auto rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-slate-300 whitespace-pre-wrap [overflow-wrap:anywhere]">${esc(f.facts)}</pre>
    <details class="mt-3"><summary class="text-sm text-slate-300 cursor-pointer">The instructions that go with them</summary><pre class="mt-2 p-4 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-slate-300 whitespace-pre-wrap">${esc(f.instructions)}</pre></details>`;
}

// Sets up a model, shows the facts, and only then lets you ask.
function talkView() {
  if (!ask.set) {
    return `<div class="grid grid-cols-1 lg:grid-cols-5 gap-6"><div class="lg:col-span-3 min-w-0">
      <fieldset><legend class="label mb-2">Who should answer?</legend><div class="space-y-2">${Object.entries(PROVIDERS).map(([k, [title, text]]) => `<label class="flex gap-3 p-4 rounded-xl border cursor-pointer ${k === ask.kind ? 'border-cyan-500/50 bg-cyan-500/5' : 'border-slate-800'}"><input type="radio" name="ask-kind" value="${k}" ${k === ask.kind ? 'checked' : ''} class="mt-1"><span><span class="block text-sm font-semibold">${title}</span><span class="block text-sm text-slate-400">${text}</span></span></label>`).join('')}</div></fieldset>
      ${ask.kind === 'claude' ? '' : `<label class="block mt-4"><span class="label">Address</span><input name="ask-url" type="url" value="${esc(ask.url[ask.kind])}" placeholder="https://example.com/v1" class="${field} mt-1.5 font-mono" spellcheck="false"></label>`}
      <label class="block mt-4"><span class="label">Key</span><input name="ask-key" type="password" value="${esc(ask.key)}" autocomplete="off" class="${field} mt-1.5 font-mono"><span class="block text-xs text-slate-400 mt-1">${ask.kind === 'claude' ? 'Leave it empty if you’re signed in with ant auth login, or if ANTHROPIC_API_KEY is set where you started DiamondKube.' : ask.kind === 'local' ? 'Most programs on your own computer don’t need one.' : 'You can also set DIAMONDKUBE_LLM_KEY where you started DiamondKube, and leave this empty.'} It’s only kept in memory.</span></label>
      <label class="flex gap-3 mt-4 text-sm"><input type="checkbox" name="ask-hide" ${ask.hide ? 'checked' : ''} class="mt-1"><span>Hide the names of my apps, namespaces, services, accounts, nodes and images<span class="block text-xs text-slate-400">They become numbers. You still see the real names in the answers.</span></span></label>
      ${ask.models ? `<label class="block mt-4"><span class="label">Model</span><select name="ask-model" class="${field} mt-1.5 font-mono">${ask.models.map(m => `<option ${m === ask.model ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select></label>
        <button data-do="askSet" class="btn-main mt-5">Show me what would be sent</button>` : '<button data-do="askModels" class="btn-main mt-5">See which models it has</button><p class="text-xs text-slate-400 mt-2">This sends nothing about your cluster.</p>'}</div>
      <div class="lg:col-span-2 min-w-0"><div class="panel p-5"><h3 class="font-bold">What it can’t do</h3><ul class="mt-3 space-y-3 text-sm text-slate-300">
        <li><b class="text-slate-100">Change anything.</b> It gets text and gives text. It has no tools.</li>
        <li><b class="text-slate-100">Hand you a command or a file.</b> DiamondKube takes those out, and links too.</li>
        <li><b class="text-slate-100">See your secrets.</b> It gets what DiamondKube found, and never looks in your cluster.</li>
        <li><b class="text-slate-100">Be trusted blindly.</b> It can be wrong, and an attacker can try to mislead it. The facts on the other pages come from DiamondKube itself.</li></ul></div></div></div>`;
  }
  if (!ask.facts) return '<p class="text-sm text-slate-300">DiamondKube reads your cluster first, and shows you what would be sent.</p><div class="flex flex-wrap gap-2 mt-4"><button data-do="askFacts" class="btn-main">Show me what would be sent</button><button data-do="askStop" class="btn-soft">Use another service</button></div>';
  if (!ask.seen) return `<h3 class="font-bold text-lg">This goes along with your questions</h3><p class="text-sm text-slate-400 mt-1 mb-4">Nothing has been sent yet.</p>${factsView()}
    <div class="flex flex-wrap gap-2 mt-5"><button data-do="askSeen" class="btn-main">That’s fine, let me ask</button><button data-do="askStop" class="btn-soft">Don’t send this</button></div>`;
  const front = ask.reach?.[0]?.name;
  const ideas = ['What should I do first, and why?', front ? `What could an attacker reach from ${front}?` : 'Which app is the most dangerous one if someone breaks in?', 'What was refused, and how do I fix it?'];
  const title = i => PLACES[i] || 'Open ' + state.diamond?.facets.find(f => f.id === i)?.title;
  return `<div class="flex flex-wrap items-center justify-between gap-2 mb-4"><p class="text-sm text-slate-400 min-w-0 break-words">Answers come from ${esc(ask.facts.model)}. Your questions go to ${esc(ask.facts.where)}, with the facts you saw and your last few questions.</p>
      <div class="flex flex-wrap gap-2"><button data-do="askLook" aria-expanded="${ask.look}" class="btn-soft !py-1.5 !text-xs">What’s sent</button><button data-do="askFacts" class="btn-soft !py-1.5 !text-xs">Start again with new facts</button><button data-do="askStop" class="btn-soft !py-1.5 !text-xs">Stop using it</button></div></div>
    ${ask.look ? `<div class="panel p-5 mb-5">${factsView()}</div>` : ''}
    <div id="talk" class="space-y-5">${ask.talk.map(t => `<div><p class="ml-auto w-fit max-w-[85%] px-4 py-2.5 rounded-2xl bg-cyan-500/15 border border-cyan-500/30 text-sm whitespace-pre-wrap break-words">${esc(t.q)}</p>
      ${t.a ? `<div class="mt-3 max-w-[92%] p-4 rounded-2xl bg-obsidian-900 border border-dashed border-slate-600"><p class="text-xs text-amber-200 mb-2">Written by a language model. It can be wrong.</p><div class="answer text-sm text-slate-100 whitespace-pre-wrap break-words">${esc(t.a.trim())}</div>
        ${t.cut ? '<p class="text-xs text-slate-400 mt-2">The rest was cut off.</p>' : ''}${t.see.length ? `<div class="flex flex-wrap gap-2 mt-3">${t.see.map(i => `<button data-do="askGo" data-i="${i}" class="btn-soft !py-1.5 !text-xs">${esc(title(i))}</button>`).join('')}</div>` : ''}</div>` : ''}</div>`).join('')}</div>
    ${ask.talk.length ? '' : `<div class="flex flex-wrap gap-2 mb-4">${ideas.map(i => `<button data-do="askThis" data-i="${esc(i)}" class="btn-soft !py-1.5 !text-xs text-left">${esc(i)}</button>`).join('')}</div>`}
    <div class="mt-5"><label><span class="sr-only">Your question</span><textarea name="ask-draft" rows="3" maxlength="2000" placeholder="Ask about your cluster" class="${field}" ${state.busy ? 'disabled' : ''}>${esc(ask.draft)}</textarea></label><div class="flex gap-2 mt-2"><button data-do="askSend" class="btn-main">Ask</button>${ask.stop ? '<button data-do="askAbort" class="btn-soft">Stop</button>' : ''}</div></div>`;
}

// The page around the seven questions.
function askView() {
  const fresh = ask.tab === 'talk' ? '' : '<button data-do="askFresh" class="btn-soft">Look again</button>';
  const text = ask.tab === 'rights' ? 'An app that’s hacked can do in Kubernetes whatever its account may do. So give each one only what it uses.' : ask.tab === 'talk' ? 'Optional. A language model explains what DiamondKube found. It’s off until you choose one.' : 'DiamondKube works this out itself, from your cluster’s own rules. No AI, and nothing leaves your computer.';
  return heading('Ask', text, `<div class="flex gap-2">${fresh}<button data-do="home" class="btn-soft">Back to the diamond</button></div>`)
    + `<nav aria-label="Questions" class="flex flex-wrap gap-2 mb-6">${Object.entries(TABS).map(([k, t]) => `<button data-do="asks" data-i="${k}" ${k === ask.tab ? 'aria-current="true"' : ''} class="px-4 py-2 rounded-xl border text-sm ${k === ask.tab ? 'bg-cyan-500/10 border-cyan-500/40 text-cyan-100' : 'border-slate-800 text-slate-300 hover:bg-slate-800/60'}">${t}</button>`).join('')}</nav>`
    + { reach: reachView, paths: pathsView, refused: refusedView, rights: rightsView, cloud: cloudView, ai: aiView, talk: talkView }[ask.tab]();
}

// Someone changed a field on this page.
function askChanged(name, value, checked) {
  const k = name.slice(4);
  if (k === 'hide') ask.hide = checked;
  else if (k === 'url') { ask.url[ask.kind] = value; ask.models = null; }
  else if (k === 'path') ask.path = +value;
  else ask[k] = value;
  if (k === 'from') return run('Reading your cluster…', ASK_LOAD.paths);
  if (k === 'kind') { ask.key = ''; ask.models = null; }
  if (['kind', 'app', 'path'].includes(k)) { render(); (document.querySelector(`[name=${name}]:checked`) || document.querySelector(`[name=${name}]`)).focus({ preventScroll: true }); }
}
