'use strict';

// Jobs that don't run right now: wait for their next run, and look inside while it lasts. The program does the waiting,
// so this only asks how far it is.
const RUN_STATE = { waiting: ['grey', 'Waiting'], running: ['cyan', 'Runs now'], seen: ['green', 'Seen'], missed: ['amber', 'Missed'], never: ['grey', 'Suspended'] };
let runsAsking = false;

const RUN_ACTIONS = {
  runsWait: () => run('Looking for your jobs…', async () => { state.runs = await call('runs', { apps: runsFor() }); askRuns(); }),
  runsStop: () => run('Stopping…', async () => { state.runs = await call('runs-stop', {}); }),
};

// The jobs that a look inside would help.
const runsFor = () => (state.fixes || []).filter(f => f.waits).map(f => `${f.namespace}/${f.kind}/${f.name}`);

// Asks every few seconds while the program waits. The page is only drawn again if something changed.
async function askRuns() {
  if (runsAsking) return;
  runsAsking = true;
  try {
    while (state.runs?.until) {
      await new Promise(r => setTimeout(r, 3000));
      if (state.busy) continue;
      const now = await call('runs', null, 'GET');
      if (JSON.stringify(now) === JSON.stringify(state.runs)) continue;
      state.runs = now;
      if (state.step === 4) render();
    }
  } catch { state.runs = null; } finally { runsAsking = false; }
}

// Under the bar with the fixes.
function runsPanel() {
  const want = runsFor(), jobs = (state.runs?.jobs || []).filter(j => want.includes(j.app)), until = state.runs?.until;
  if (!want.length) return '';
  const fresh = jobs.some(j => j.state === 'seen'), start = jobs.filter(j => j.app.includes('/CronJob/') && ['waiting', 'missed', 'never'].includes(j.state));
  const line = j => `<li class="py-2.5"><div class="flex flex-wrap items-center gap-2"><span class="font-mono text-sm text-cyan-300 break-all">${esc(j.app.split('/').at(-1))}</span>${chip(...RUN_STATE[j.state])}${j.schedule ? `<span class="text-xs text-slate-400 font-mono">${esc(j.schedule)}</span>` : ''}</div><p class="text-sm text-slate-400 mt-1">${esc(j.text)}</p></li>`;
  const command = j => { const [ns, , name] = j.app.split('/'); return `kubectl create job -n ${ns} --from=cronjob/${name} ${name.slice(0, 50)}-look`; };
  return `<div class="panel p-5 mb-5" id="runs"><div class="flex flex-wrap items-start justify-between gap-4"><div class="max-w-xl"><h3 class="font-semibold">${until ? 'Waiting for your jobs to run' : `${count(want.length, 'job')} could get a better fix`}</h3>
      <p class="text-sm text-slate-400 mt-1">Nobody can look inside a job that has finished. ${until ? 'Leave this program open. You can go on in the meantime.' : 'So the wizard can wait for the next run, and see which files it writes while it lasts. It only reads, and it never starts a job by itself.'}</p></div>
      <div class="flex flex-wrap gap-2">${fresh ? '<button data-do="fixes" class="btn-main">Write the fixes again</button>' : ''}${until ? '<button data-do="runsStop" class="btn-soft">Stop waiting</button>' : `<button data-do="runsWait" class="btn-soft">Wait for the next run</button>`}</div></div>
    ${jobs.length ? `<ul class="mt-3 divide-y divide-slate-800">${jobs.map(line).join('')}</ul>` : ''}
    ${until && start.length ? `<details class="mt-3"><summary class="text-sm text-slate-300 cursor-pointer">Or start one now</summary><p class="text-sm text-slate-400 mt-2">Only do this if an extra run does no harm. It does its real work.</p><pre class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap break-all">${esc(start.map(command).join('\n'))}</pre></details>` : ''}</div>`;
}
