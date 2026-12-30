'use strict';
// The page of the browser demo is DiamondKube's own. This script comes first: it answers the page's questions with
// the program in the worker, instead of the one that would run on your computer.

(() => {
  sessionStorage.setItem('diamondkube', 'demo'); // the program expects this instead of a secret
  const version = document.currentScript.src.split('?')[1] ?? '';
  const worker = new Worker('worker.js?' + version);
  const open = new Map(); // by number: what waits for an answer
  let ids = 0, ready, failed;
  const started = new Promise((yes, no) => { ready = yes; failed = no; });
  started.catch(() => {}); // it's shown on the loading screen

  const text = (id, s) => { const e = document.getElementById(id); if (e) e.textContent = s; };
  const MB = n => (n / 1e6).toFixed(0);
  worker.onerror = e => stuck(e.message || 'the worker didn’t start');
  worker.onmessage = ({ data: m }) => {
    const x = open.get(m.id);
    switch (m.kind) {
      case 'loaded': {
        const part = m.size ? Math.min(100, Math.round(m.got / m.size * 100)) : 0;
        document.getElementById('demo-bar')?.style.setProperty('width', part + '%');
        text('demo-step', part === 100 ? 'Starting the pretend cluster…' : `Loading the program: ${MB(m.got)}${m.size ? ' of ' + MB(m.size) : ''} MB`);
        break;
      }
      case 'ready': ready(); document.getElementById('demo-load')?.remove(); break;
      case 'failed': stuck(m.why); break;
      case 'ran': open.delete(m.id); x(m); break;
      case 'files': open.delete(m.id); x(m.files); break;
      case 'start': x.start(m); break;
      case 'data': x.body.enqueue(m.data); break;
      case 'end': open.delete(m.id); try { x?.body.close(); } catch { /* it was stopped */ } break;
    }
  };
  function stuck(why) {
    failed(new Error(why));
    text('demo-step', `The demo couldn’t start: ${why}. It needs a recent browser, and about 500 MB of memory. A computer works better than a phone.`);
    for (const x of open.values()) x.fail?.(new Error(why));
  }

  // What needs the outside world can't work here. Say so, before anyone types a secret into a website.
  const NO = {
    'assistant-models': 'The demo has no connection to the outside, so it can’t ask a language model. Don’t type a key into a website. The assistant’s other answers work here, because they need no model.',
    'watcher-test': 'The demo has no connection to the outside, so it can’t send a message.',
  };
  NO.watcher = 'The demo can’t start the watcher, because it could send no messages. What you typed went nowhere. On your own cluster, it checks your protection every minute.';
  NO.assistant = NO['assistant-models'];
  const usual = window.fetch.bind(window);
  window.fetch = async (path, o = {}) => {
    if (!String(path).startsWith('api/')) return usual(path, o);
    const no = o.method === 'POST' && NO[path.slice(4)];
    if (no) return Response.json({ error: no }, { status: 400 });
    await started;
    o.signal?.throwIfAborted();
    const id = ++ids;
    return new Promise((yes, fail) => {
      let body;
      const stream = new ReadableStream({ start(c) { body = c; }, cancel() { worker.postMessage({ kind: 'stop', id }); } });
      const stop = e => { fail(e); try { body.error(e); } catch { /* it's already over */ } };
      open.set(id, { body, fail: stop, start: m => yes(new Response([204, 304].includes(m.status) ? null : stream, { status: m.status, headers: m.headers })) });
      o.signal?.addEventListener('abort', () => { worker.postMessage({ kind: 'stop', id }); stop(o.signal.reason); });
      worker.postMessage({ kind: 'ask', id, method: o.method ?? 'GET', path: '/' + path, headers: o.headers ?? {}, body: o.body });
    });
  };

  document.addEventListener('DOMContentLoaded', () => {
    const load = document.createElement('div');
    load.id = 'demo-load';
    load.className = 'fixed inset-0 z-50 bg-obsidian-950 flex items-center justify-center p-6';
    load.innerHTML = `<div class="max-w-md w-full" role="status"><h2 class="text-2xl font-bold tracking-tight">DiamondKube, in your browser</h2>
      <p class="text-sm text-slate-400 mt-3">This is the real program, with a pretend Kubernetes cluster next to it. You can turn everything on, attack it, and undo it. Nothing gets installed, and nothing leaves this page.</p>
      <div class="h-2 rounded-full bg-slate-800 mt-6 overflow-hidden"><div id="demo-bar" class="h-full bg-gradient-to-r from-cyan-500 to-emerald-500" style="width:0"></div></div>
      <p id="demo-step" class="text-sm text-slate-300 mt-3">Loading the program…</p></div>`;
    document.body.append(load);
    const bar = document.createElement('div');
    bar.id = 'demo-note';
    bar.className = 'border-b border-cyan-500/30 bg-cyan-500/10 text-sm text-cyan-100';
    bar.innerHTML = `<div class="max-w-7xl mx-auto px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
      <p><strong>Demo.</strong> The program is real, the cluster is made up. It all runs in your browser, and waiting goes ten times faster.</p>
      <div class="flex flex-wrap gap-2"><button id="demo-files" class="btn-soft !py-1.5 !text-xs">Download its files</button>
      <a class="btn-soft !py-1.5 !text-xs" href="https://github.com/cyberpunk042/diamondkube#readme" target="_blank" rel="noopener">Use it on your cluster</a></div></div>`;
    document.body.prepend(bar);
    new MutationObserver(buttons).observe(document.getElementById('content'), { childList: true, subtree: true });
    document.getElementById('demo-files').onclick = async () => {
      await started;
      const files = await new Promise(yes => { const id = ++ids; open.set(id, yes); worker.postMessage({ kind: 'files', id }); });
      const b = document.getElementById('demo-files');
      if (!files.length) { b.textContent = 'Nothing saved yet'; setTimeout(() => { b.textContent = 'Download its files'; }, 2500); return; }
      const a = document.createElement('a');
      a.href = URL.createObjectURL(zip(files));
      a.download = 'diamondkube-demo.zip';
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
  });

  // A visitor has no terminal. So the commands that change the cluster get a button, which carries them out.
  const runs = /^(kubectl patch (deployment|statefulset|daemonset|cronjob) -n \S+ \S+ --patch-file \S+|helm (install|upgrade) kyverno-policies .*)$/;
  const done = new Map(); // what a command said, because the page draws itself anew all the time
  const buttons = () => {
    for (const pre of document.querySelectorAll('#content pre:not([data-demo])')) {
      pre.dataset.demo = '';
      const lines = pre.textContent.trim();
      if (!lines || !lines.split('\n').every(l => runs.test(l))) continue;
      const box = document.createElement('div');
      box.innerHTML = '<button class="btn-soft mt-3 !py-1.5 !text-xs">Run it in the demo</button><p role="status" class="text-xs font-mono text-slate-300 mt-2 whitespace-pre-wrap break-words"></p>';
      const [button, out] = box.children;
      out.textContent = done.get(lines) ?? '';
      button.onclick = async () => {
        button.disabled = true;
        const m = await new Promise(yes => { const id = ++ids; open.set(id, yes); worker.postMessage({ kind: 'run', id, lines }); });
        done.set(lines, m.said + '\nDone. Now look again.');
        out.textContent = done.get(lines); button.disabled = false;
      };
      pre.after(box);
    }
  };

  // zip packs files without making them smaller. That needs only a few numbers around each.
  function zip(files) {
    const crc = b => {
      let c = ~0;
      for (const x of b) { c ^= x; for (let i = 0; i < 8; i++) c = c >>> 1 ^ (c & 1 ? 0xedb88320 : 0); }
      return ~c >>> 0;
    };
    const numbers = (...l) => { // each is [how many bytes, number]
      const v = new DataView(new ArrayBuffer(l.reduce((n, [s]) => n + s, 0)));
      let at = 0;
      for (const [s, n] of l) { if (s === 2) v.setUint16(at, n, true); else v.setUint32(at, n, true); at += s; }
      return new Uint8Array(v.buffer);
    };
    const parts = [], index = [], day = 0x21; // 1 January 1980, the first that a zip knows
    let at = 0, listed = 0;
    for (const f of files) {
      const name = new TextEncoder().encode(f.name), same = [[2, 20], [2, 0x800], [2, 0], [2, 0], [2, day], [4, crc(f.data)], [4, f.data.length], [4, f.data.length], [2, name.length], [2, 0]];
      const head = numbers([4, 0x04034b50], ...same);
      const entry = numbers([4, 0x02014b50], [2, 0x0314], ...same, [2, 0], [2, 0], [2, 0], [4, ((f.run ? 0o100755 : 0o100644) << 16) >>> 0], [4, at]);
      parts.push(head, name, f.data);
      index.push(entry, name);
      at += head.length + name.length + f.data.length;
      listed += entry.length + name.length;
    }
    return new Blob([...parts, ...index, numbers([4, 0x06054b50], [2, 0], [2, 0], [2, files.length], [2, files.length], [4, listed], [4, at], [2, 0])], { type: 'application/zip' });
  }
})();
