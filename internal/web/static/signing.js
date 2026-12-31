'use strict';

// Everything about whose images may run: who signs them, from which branch, what they must prove, and what they say.

const SIGNERS = { key: 'I have a cosign key', github: 'GitHub Actions', notary: 'Notary, with a certificate' };
const PROOFS = {
  Build: ['How it was built', 'Which repository, commit and workflow it comes from. The format is called SLSA provenance.'],
  Contents: ['What’s inside', 'A list of all its parts, called an SBOM.'],
};

// Keys in the cloud never leave it. Their public half is all we need.
const CLOUD_KEYS = [['AWS', 'awskms:///alias/images'], ['Google Cloud', 'gcpkms://projects/P/locations/L/keyRings/R/cryptoKeys/K/versions/1'], ['Azure', 'azurekms://VAULT.vault.azure.net/images'], ['HashiCorp Vault', 'hashivault://images']];

// Tells whether some images have to be signed.
const mustSign = () => state.choices.images !== 'Off' && state.choices.signedPlaces.length > 0;

// The details for image signatures: whose they must be, and from where images may come.
function signing() {
  const c = state.choices, strict = c.images === 'Known';
  if (c.images === 'Off') return '';
  // A saved place stays in the list, even if no app uses it any more.
  const places = [...state.overview.places, ...c.signedPlaces.filter(n => !state.overview.places.some(p => p.name === n)).map(name => ({ name, apps: 0 }))];
  return `<div class="panel p-5 -mt-3 mb-7"><fieldset><legend class="font-semibold text-sm">Which of these are yours, and signed?</legend>
    <p class="text-xs text-slate-400 mt-1">These are the places your apps’ images come from. ${strict ? 'You can leave them all unticked. Any other place is refused.' : 'Images from places you don’t tick aren’t checked.'}</p>
    <div class="mt-3 divide-y divide-slate-800">${places.map(p => `<label class="flex items-center justify-between gap-3 py-2.5 cursor-pointer"><span class="flex items-center gap-3 min-w-0">
      <input type="checkbox" name="signedPlaces" value="${esc(p.name)}" ${c.signedPlaces.includes(p.name) ? 'checked' : ''} class="accent-cyan-400 w-4 h-4 shrink-0"><span class="font-mono text-sm text-cyan-300 break-all">${esc(p.name)}</span></span>
      <span class="text-xs text-slate-400 shrink-0">${count(p.apps, 'app')}</span></label>`).join('') || '<p class="py-2 text-sm text-slate-400">No app uses an image yet.</p>'}</div></fieldset>
    ${c.signedPlaces.length ? signer() + proofs() : ''}</div>`;
}

// Asks who signs them, and for GitHub also from where.
function signer() {
  const c = state.choices;
  const input = 'mt-2 w-full p-3 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-200 placeholder:text-slate-500';
  const pick = (name, value, title, now) => `<label class="flex items-center gap-2 text-sm cursor-pointer"><input type="radio" name="${name}" value="${value}" ${now === value ? 'checked' : ''} class="accent-cyan-400 w-4 h-4">${title}</label>`;
  const row = 'flex flex-wrap gap-x-6 gap-y-2 mt-3', label = 'block mt-4 text-xs text-slate-400';
  const how = {
    key: () => `<label class="${label}">Your public key, usually in cosign.pub. Never paste the private one.<textarea name="signKey" rows="4" spellcheck="false" placeholder="-----BEGIN PUBLIC KEY-----" class="${input}">${esc(c.signKey)}</textarea></label>
      <details class="mt-3 text-xs text-slate-400"><summary class="cursor-pointer">My key is in a cloud, or in Vault</summary><p class="mt-2">Good: it never leaves there. This prints its public half. Paste that above, and Kyverno needs no access to your cloud.</p>
      ${CLOUD_KEYS.map(([name, uri]) => `<p class="mt-2"><span class="font-semibold text-slate-300">${name}</span><span class="block font-mono text-cyan-300 break-all">cosign public-key --key ${esc(uri)}</span></p>`).join('')}</details>`,
    github: () => `<label class="${label}">The GitHub account that builds them, or one repository. This only works for images signed without a key.<input name="signGitHub" value="${esc(c.signGitHub)}" spellcheck="false" placeholder="acme or acme/shop" class="${input}"></label>
      <fieldset class="mt-4"><legend class="text-xs text-slate-400">Built from where? Anyone who may push can start a workflow on a branch of their own.</legend>
      <div class="${row}">${pick('from', 'any', 'Any branch', state.from)}${pick('from', 'branch', 'One branch', state.from)}${pick('from', 'tags', 'Only version tags', state.from)}</div></fieldset>
      ${state.from === 'branch' ? `<label class="${label}">The branch<input name="branch" value="${esc(state.branch)}" spellcheck="false" placeholder="main" class="${input}"></label>` : ''}
      ${state.from === 'any' ? '' : `<p class="mt-2 text-xs text-slate-400">Protect ${state.from === 'tags' ? 'your tags' : 'this branch'} on GitHub too. Otherwise anyone who may push can still use ${state.from === 'tags' ? 'one' : 'it'}.</p>`}`,
    notary: () => `<label class="${label}">The certificate of your signer, or of the authority that issued it. Never paste a private key.<textarea name="signCert" rows="4" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----" class="${input}">${esc(c.signCert)}</textarea></label>
      <p class="mt-2 text-xs text-slate-400">With an authority’s certificate, everyone who has one from there can sign. When a signer’s certificate ends, its images can’t start any more until you sign them again.</p>`,
  };
  return `<fieldset class="mt-5"><legend class="font-semibold text-sm">Who signs them?</legend><div class="${row}">${Object.entries(SIGNERS).map(([k, v]) => pick('signer', k, v, state.signer)).join('')}</div>
    ${how[state.signer]()}</fieldset>`;
}

// Asks what an image must prove, besides who signed it.
function proofs() {
  if (state.signer === 'notary') return '<p class="mt-5 text-xs text-slate-400">Proof of how an image was built, or of what’s inside, needs a cosign key or GitHub.</p>';
  return `<fieldset class="mt-5"><legend class="font-semibold text-sm">What else must they prove?</legend>
    <p class="text-xs text-slate-400 mt-1">The same signer has to state it. A signature alone doesn’t say any of this.</p>
    <div class="mt-3 space-y-2.5">${Object.entries(PROOFS).map(([k, [title, text]]) => `<label class="flex items-start gap-3 cursor-pointer"><input type="checkbox" name="proofs" value="${k}" ${state.choices.proofs.includes(k) ? 'checked' : ''} class="accent-cyan-400 w-4 h-4 mt-0.5 shrink-0">
      <span class="text-sm">${title}<span class="block text-xs text-slate-400">${text}</span></span></label>`).join('')}</div></fieldset>`;
}

// What's missing in these answers, or nothing.
function noSigner() {
  const c = state.choices;
  if (c.images === 'Signed' && !c.signedPlaces.length) return 'Under “Which images may run?”, tick at least one place whose images you sign.';
  if (!mustSign()) return '';
  const field = { key: 'signKey', github: 'signGitHub', notary: 'signCert' }[state.signer];
  if (state.signer !== 'github' && c[field].includes('PRIVATE KEY')) {
    c[field] = '';
    return `That was your private key, so we removed it. It never left this page. ${state.signer === 'key' ? 'Paste the public one, usually in cosign.pub.' : 'Paste only your certificate.'}`;
  }
  if (!c[field].trim()) return { key: 'Paste your public key, so we can recognise your signature.', github: 'Name the GitHub account that builds your images.', notary: 'Paste your certificate, so we can recognise your signature.' }[state.signer];
  return state.signer === 'github' && state.from === 'branch' && !state.branch.trim() ? 'Name the branch that your images are built from, or choose “Any branch”.' : '';
}

// The signer as the server wants it: only the one that is chosen.
function chosenSigner() {
  const c = state.choices, is = s => state.signer === s;
  return {
    signKey: is('key') ? c.signKey : '', signGitHub: is('github') ? c.signGitHub : '', signCert: is('notary') ? c.signCert : '',
    signFrom: !is('github') || state.from === 'any' ? '' : state.from === 'tags' ? 'refs/tags/' : `refs/heads/${state.branch.trim()}`, proofs: is('notary') ? [] : c.proofs,
  };
}

// Sets the questions to the signer of saved answers.
function openSigner() {
  const c = state.choices, from = c.signFrom || '';
  c.signCert ||= '';
  c.proofs ||= [];
  state.signer = c.signGitHub ? 'github' : c.signCert ? 'notary' : 'key';
  state.from = !from ? 'any' : from === 'refs/tags/' ? 'tags' : 'branch';
  state.branch = state.from === 'branch' ? from.replace('refs/heads/', '') : 'main';
}

// What the images say about themselves, as far as the right signer said it.
function imageFacts() {
  const l = state.plan.proofs || [];
  if (!l.length || !mustSign()) return '';
  const built = p => {
    if (!p.repository) return '';
    const at = p.commit ? ` at commit <span class="font-mono text-cyan-300">${esc(p.commit.slice(0, 7))}</span>` : '', ref = (p.ref || '').replace(/^refs\/(heads|tags)\//, '');
    return `<li>Built from <span class="font-mono text-cyan-300 break-all">${esc(p.repository)}</span>${ref ? `, ${p.ref.startsWith('refs/tags/') ? 'tag' : 'branch'} <span class="font-mono text-cyan-300">${esc(ref)}</span>` : ''}${at}${p.workflow ? `, by <span class="font-mono break-all">${esc(p.workflow.split('/').pop())}</span>` : ''}</li>`;
  };
  const soon = p => p.ends && new Date(p.ends) - Date.now() < 30 * 864e5;
  return `<div class="panel p-5 mb-5"><h3 class="font-semibold">What your images prove</h3><p class="text-sm text-slate-400 mt-1">We read this from your registry, and only believe what the signer you chose has signed.</p>
    <ul class="mt-3 divide-y divide-slate-800">${l.map(p => `<li class="py-3"><div class="flex flex-wrap items-center justify-between gap-2"><span class="font-mono text-sm text-slate-200 break-all">${esc(p.image)}</span>${p.problem ? chip('red', 'Not enough') : chip('green', 'Proven')}</div>
      ${p.problem ? `<p class="text-sm text-slate-300 mt-1">It ${esc(p.problem)}</p>` : ''}
      <ul class="text-sm text-slate-400 mt-1 space-y-0.5">${built(p)}${p.contents ? `<li>Lists ${count(p.parts, 'part')} (${esc(p.contents)})</li>` : ''}${p.ends && !p.problem ? `<li class="${soon(p) ? 'text-amber-200' : ''}">Its certificate ends on ${esc(p.ends)}. After that, it can’t start until you sign it again.</li>` : ''}</ul></li>`).join('')}</ul></div>`;
}
