'use strict';

// Everything about new images that wait until your scanner has looked at them: the question, and what comes of it.

const SCAN_FIRST = { Off: 'Start at once', On: 'Wait for the scan' };

// Why this cluster can't let an image wait. It's empty if it can.
const noWait = () => state.overview.scanFirst ? '' : state.overview.scanner === 'Trivy Operator' ? 'This needs Kubernetes 1.30 or later, and a newer Kyverno.'
  : `Only Trivy Operator can scan an image before it starts. ${state.overview.scanner ? `Here, ${state.overview.scanner} looks once it runs.` : 'Step 2 shows how to install it.'}`;

// The question of step 3 about images that nobody has scanned.
function scanQuestion(group) {
  const on = state.choices.scanFirst === 'On', why = noWait();
  return group('scanFirst', 'May an image start before it was scanned?', [
    ['Off', SCAN_FIRST.Off, 'A new image already runs while your scanner looks at it.'],
    ['On', SCAN_FIRST.On, 'A new image first waits, usually for a minute or two. One that was scanned before starts at once.']], why && !on)
    + (why ? `<p class="text-sm ${on ? 'text-amber-200' : 'text-slate-400'} -mt-4 mb-7">${esc(why)}${on ? ' Until then, choose “Start at once”.' : ''}</p>` : '');
}

// What to know about it before you turn it on.
function scanNotice() {
  if (state.choices.scanFirst !== 'On' || state.choices.strictness === 'Audit Only') return '';
  return `<p class="mb-5 p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-sm text-amber-200">A pod with a new image waits until it was scanned. The watcher from step 7 then lets it start, so start that too: without it, new images don’t start at all. Your scanner also needs the password of a private registry. Known images never wait, and Undo lets everything go.</p>`;
}

// An app whose only problem is that its image wasn't scanned isn't refused. It waits.
const onlyScan = r => r.blocked && r.findings.every(f => !f.blocked || f.rule === 'scanned-images');
const waitCount = () => state.plan.results.filter(onlyScan).length;
const waitText = () => `${count(waitCount(), 'app')} would wait for ${waitCount() === 1 ? 'its' : 'their'} scan`;
