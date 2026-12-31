'use strict';

// Fixes and the setup as a pull request. The program uses the git on this computer, so it needs no token.
const proposal = { open: '', repository: '', folder: 'kubernetes-protection', fixes: null, setup: null };

// The box for one kind of change: 'fixes' or 'setup'.
function proposeIt(what) {
  const p = proposal[what], setup = what === 'setup';
  if (proposal.open !== what) return `<button data-do="proposeOpen" data-what="${what}" class="btn-soft mt-4">${setup ? 'Put it in a repository…' : 'Put the fixes in your repository…'}</button>`;
  return `<form id="propose" data-what="${what}" class="mt-5 pt-5 border-t border-slate-800">
    <h4 class="font-semibold">As a pull request</h4>
    <p class="text-sm text-slate-400 mt-1">${setup ? 'Everything as files, in a folder of a repository.' : 'Each fix goes into the file that defines the app. All other lines stay as they are.'} You see the changes first. This uses git on your computer, with the access that you already have.</p>
    <div class="flex flex-wrap gap-3 mt-4 items-end">
      <label class="text-sm text-slate-300 grow basis-72">Repository<input name="repository" value="${esc(proposal.repository)}" required autocomplete="off" spellcheck="false" placeholder="https://github.com/me/infra" class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-100"></label>
      ${setup ? `<label class="text-sm text-slate-300 basis-52">Folder<input name="folder" value="${esc(proposal.folder)}" autocomplete="off" spellcheck="false" class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-100"></label>` : ''}
      <button class="btn-soft">${p ? 'Look again' : 'See the changes'}</button></div>
    ${p ? proposed(p) : ''}</form>`;
}

// What a pull request would change, or where it is.
function proposed(p) {
  const left = p.left?.length ? `<div class="mt-4 text-sm text-amber-200"><p>Not in it:</p><ul class="mt-1 list-disc pl-5 space-y-1">${p.left.map(l => `<li class="break-words">${esc(l)}</li>`).join('')}</ul></div>` : '';
  if (p.pushed) return `<p role="status" class="text-sm text-emerald-300 mt-4 break-words">${p.opened ? 'The request is open.' : `Pushed to the branch <span class="font-mono">${esc(p.branch)}</span>. Nothing else in the repository changed.`}</p>
    ${/^https:\/\//.test(p.link || '') ? `<a href="${esc(p.link)}" target="_blank" rel="noopener noreferrer" class="btn-main mt-3 inline-block">${p.opened ? 'See it' : 'Open the pull request'}</a>` : ''}${left}`;
  if (!p.files?.length) return `<p role="status" class="text-sm text-slate-300 mt-4">Nothing would change in this repository.</p>${left}`;
  return `<p role="status" class="text-sm text-slate-300 mt-4">${count(p.files.length, 'file', 'files')} would change:</p>
    <pre id="diff" tabindex="0" aria-label="Changes" class="mt-2 p-3 max-h-96 overflow-auto rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-slate-400">${p.diff.split('\n').map(diffLine).join('\n')}</pre>${left}
    <button type="button" data-do="proposePush" data-what="${esc(proposal.open)}" class="btn-main mt-4">Push it to a new branch</button>
    <p class="text-xs text-slate-400 mt-2 break-words">${esc(p.branch)}, in ${esc(p.repository)}. Then you open the pull request there.</p>`;
}

// One line of a difference, in its colour. The sign in front says the same without colour.
function diffLine(l) {
  const color = /^(diff|index|new file|deleted file|\+\+\+|---)/.test(l) ? 'text-slate-500' : l[0] === '+' ? 'text-emerald-300' : l[0] === '-' ? 'text-red-300' : l[0] === '@' ? 'text-cyan-300' : '';
  return color ? `<span class="${color}">${esc(l)}</span>` : esc(l);
}

const askProposal = (what, digest) => call('propose', { what, digest, repository: proposal.repository, folder: proposal.folder });

const PROPOSE_ACTIONS = {
  proposeOpen: ({ what }) => { proposal.open = what; render(); document.querySelector('#propose input')?.focus(); },
  proposePush: ({ what }) => run('Pushing…', async () => { proposal[what] = await askProposal(what, proposal[what].digest); }),
};

// What you type survives when the page is drawn again.
addEventListener('input', e => { if (e.target.form?.id === 'propose') proposal[e.target.name] = e.target.value; });

addEventListener('submit', e => {
  if (e.target.id !== 'propose') return;
  e.preventDefault();
  const what = e.target.dataset.what;
  proposal[what] = null;
  run('Comparing with the repository…', async () => { proposal[what] = await askProposal(what, ''); });
});
