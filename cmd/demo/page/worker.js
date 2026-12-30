'use strict';
// The demo's program: DiamondKube itself and a pretend cluster, both in one file of WebAssembly. It runs here, next
// to the page, so the page never freezes.
importScripts('files.js', 'clock.js', 'wasm_exec.js');

const get = fetch.bind(globalThis);
// DiamondKube would now ask registries and lists on the internet. In the demo, nothing leaves your browser.
globalThis.fetch = () => Promise.reject(new TypeError('the demo has no connection to the outside'));

const tell = (kind, more, move) => postMessage({ kind, ...more }, move ?? []);
globalThis.demoReady = () => tell('ready');
globalThis.demoFailed = why => tell('failed', { why });

const stops = new Map(); // by the number of the request
onmessage = ({ data: m }) => {
  if (m.kind === 'files') { tell('files', { id: m.id, files: fs.saved() }); return; }
  if (m.kind === 'stop') { stops.get(m.id)?.(); return; }
  if (m.kind === 'run') { demoRun(m.lines, said => tell('ran', { id: m.id, said })); return; }
  stops.set(m.id, demoAsk(m.method, m.path, m.headers, new TextEncoder().encode(m.body ?? ''), (x, headers) => {
    if (x === null) { stops.delete(m.id); tell('end', { id: m.id }); } else if (typeof x === 'number') tell('start', { id: m.id, status: x, headers });
    else tell('data', { id: m.id, data: x }, [x.buffer]);
  }));
};

(async () => {
  try {
    const r = await get('demo.wasm.gz' + location.search);
    if (!r.ok) throw new Error(`the server answered ${r.status}`);
    const size = Number(r.headers.get('Content-Length'));
    let got = 0, told = 0;
    const counted = r.body.pipeThrough(new TransformStream({ transform(b, out) {
      got += b.length;
      if (got - told > 3e5 || got === size) { told = got; tell('loaded', { got, size }); }
      out.enqueue(b);
    } }));
    const go = new Go();
    go.env = { HOME, USER: 'demo', KUBECONFIG: HOME + '/kubeconfig' };
    const { instance } = await WebAssembly.instantiateStreaming(
      new Response(counted.pipeThrough(new DecompressionStream('gzip')), { headers: { 'Content-Type': 'application/wasm' } }), go.importObject);
    go.run(instance).then(() => tell('failed', { why: 'the program stopped' }), e => tell('failed', { why: e.message }));
  } catch (e) { tell('failed', { why: e.message }); }
})();
