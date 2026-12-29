// Draws the diagrams of the documentation, each in a light and a dark version: node ui/diagrams.js
// For the example shop: node ui/diagrams.js ../diamondkube-example/docs example
const fs = require('fs');
const path = require('path');

const out = process.argv[2] || path.join(__dirname, '..', 'docs', 'images');
const THEMES = {
  light: { page: '#ffffff', area: '#f4f7fb', box: '#ffffff', edge: '#c3cedd', text: '#0f172a', soft: '#526077', line: '#7c8aa0',
    cyan: '#0e7490', cyanBox: '#e7f8fc', green: '#047857', greenBox: '#e8f8f1', red: '#be123c', redBox: '#fdeef1', amber: '#92560a', amberBox: '#fdf5e2' },
  dark: { page: '#0d1117', area: '#121a2b', box: '#0a0f1c', edge: '#2f3e58', text: '#e8eef7', soft: '#9fb0c7', line: '#7486a0',
    cyan: '#4fd8ee', cyanBox: '#0b2a38', green: '#4ade9f', greenBox: '#0a2b22', red: '#fb8197', redBox: '#33131e', amber: '#f5c451', amberBox: '#30250c' },
};
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');

// The kit. Every shape takes its place first, then its text.
function kit(c) {
  const el = [], put = s => el.push(s);
  const words = (x, y, s, { size = 14, color = c.text, weight = 400, anchor = 'start', mono = false } = {}) =>
    put(`<text x="${x}" y="${y}" font-size="${size}" font-weight="${weight}" fill="${color}" text-anchor="${anchor}"${mono ? ' font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"' : ''}>${esc(s)}</text>`);
  const lines = (x, y, list, o = {}, gap = 18) => list.forEach((s, i) => words(x, y + i * gap, s, o));
  const area = (x, y, w, h, title, color = 'soft') => {
    put(`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="16" fill="${c.area}" stroke="${c.edge}"/>`);
    if (title) words(x + 18, y + 27, title, { size: 13, weight: 600, color: c[color] });
  };
  const box = (x, y, w, h, title, sub = [], color = '') => {
    put(`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10" fill="${color ? c[color + 'Box'] : c.box}" stroke="${color ? c[color] : c.edge}" stroke-width="${color ? 1.5 : 1}"/>`);
    const all = [].concat(sub), top = y + h / 2 - (all.length * 17) / 2 + 5;
    words(x + w / 2, top, title, { weight: 600, size: 15, anchor: 'middle', color: color ? c[color] : c.text });
    lines(x + w / 2, top + 19, all, { size: 12.5, color: c.soft, anchor: 'middle' }, 17);
  };
  // points: [[x, y], …]. A refused arrow ends in a cross.
  const arrow = (points, { color = 'line', label = '', at, dash = false, no = false, anchor = 'middle' } = {}) => {
    const [x, y] = points.at(-1), [px, py] = points.at(-2), d = Math.hypot(x - px, y - py), ux = (x - px) / d, uy = (y - py) / d;
    const ink = no ? c.red : c[color];
    const end = no ? [x - ux * 9, y - uy * 9] : [x - ux * 7, y - uy * 7];
    put(`<path d="M${points.slice(0, -1).concat([end]).map(p => p.map(n => +n.toFixed(1)).join(' ')).join('L')}" fill="none" stroke="${ink}" stroke-width="2" stroke-linejoin="round"${dash || no ? ' stroke-dasharray="6 5"' : ''}/>`);
    if (no) put(`<path d="M${x - 8} ${y - 8}L${x + 8} ${y + 8}M${x + 8} ${y - 8}L${x - 8} ${y + 8}" stroke="${ink}" stroke-width="3" stroke-linecap="round"/>`);
    else put(`<path d="M${x} ${y}L${(x - ux * 11 - uy * 6).toFixed(1)} ${(y - uy * 11 + ux * 6).toFixed(1)}L${(x - ux * 11 + uy * 6).toFixed(1)} ${(y - uy * 11 - ux * 6).toFixed(1)}Z" fill="${ink}"/>`);
    if (label) lines(...(at || [(px + x) / 2, (py + y) / 2 - 9]), [].concat(label), { size: 12.5, color: no ? c.red : color === 'line' ? c.soft : ink, anchor }, 16);
  };
  return { put, words, lines, area, box, arrow, c, el };
}

const EXAMPLE = {
  attacks: { size: [960, 470], about: 'Seven attacks on the shop, and who refuses each one. KubeArmor refuses a shell, the package manager, a dropped tool and reading credentials. Network rules refuse the old worker, and data sent to the internet. Kyverno refuses a replaced image.', draw(k) {
    k.words(160, 40, 'The attack', { size: 15, weight: 600, anchor: 'middle' }); k.words(530, 40, 'Who refuses it', { size: 15, weight: 600, anchor: 'middle' }); k.words(806, 40, 'What must still work', { size: 15, weight: 600, anchor: 'middle' });
    const rows = ['Open a shell', 'Run the package manager', 'Drop a tool and run it', 'Steal the credentials', 'Order from legacy-worker', 'Send data to the internet', 'Replace the image'];
    const y = i => 62 + i * 56;
    rows.forEach((r, i) => k.box(20, y(i), 280, 42, `${i + 1}. ${r}`, [], 'red'));
    k.box(430, y(0), 200, y(3) + 42 - y(0), 'KubeArmor', ['looks inside the', 'running app'], 'green');
    k.box(430, y(4), 200, y(5) + 42 - y(4), 'Network rules', ['look at who connects', 'to whom'], 'green');
    k.box(430, y(6), 200, 42, 'Kyverno', [], 'green');
    rows.forEach((r, i) => k.arrow([[300, y(i) + 21], [416, y(i) + 21]], { no: true }));
    k.box(680, y(0), 252, y(3) + 42 - y(0), 'checkout-api', ['keeps taking orders']); k.box(680, y(4), 252, y(5) + 42 - y(4), 'The storefront', ['still reaches checkout, and names', 'can still be looked up']); k.box(680, y(6), 252, 42, 'The real, signed image starts', []);
  } },
};

const DIAGRAMS = process.argv[3] === 'example' ? EXAMPLE : {
  overview: { size: [960, 470], about: 'DiamondKube runs on your computer. It reads your cluster, applies policies after you agree, and writes files for Git. The tools in the cluster enforce the policies.', draw(k) {
    k.area(20, 20, 300, 430, 'Your computer');
    k.box(44, 66, 252, 62, 'Your diamond', 'eight sides, and what to do first', 'cyan');
    k.box(44, 146, 252, 62, 'Ask', 'what could an attacker reach?', 'cyan');
    k.box(44, 226, 252, 62, 'The wizard', 'preview, apply, prove, undo', 'cyan');
    k.box(44, 306, 252, 62, 'Check', 'is it all still there?', 'cyan');
    k.lines(170, 402, ['One program. It leaves nothing in', 'your cluster but the policies.'], { size: 12.5, color: k.c.soft, anchor: 'middle' });
    k.area(520, 20, 420, 300, 'Your cluster');
    [['Kyverno', 'what may start'], ['KubeArmor, Tetragon', 'what it may do'], ['Network rules', 'who may connect'], ['Istio', 'who is calling'], ['Your scanner', 'known holes'], ['The watcher', 'optional, only reads']]
      .forEach(([t, s], i) => k.box(542 + (i % 2) * 194, 60 + Math.floor(i / 2) * 82, 182, 66, t, s, i === 5 ? 'amber' : 'green'));
    k.arrow([[520, 100], [320, 100]], { label: 'reads' });
    k.arrow([[320, 257], [520, 257]], { color: 'cyan', label: 'writes policies,', at: [420, 231] });
    k.words(420, 247, 'only after your yes', { size: 12.5, color: k.c.cyan, anchor: 'middle' });
    k.box(560, 372, 340, 62, 'Your infrastructure repository', 'policies, fixes and settings, as files');
    k.arrow([[320, 403], [560, 403]], { label: 'exports files, you commit' });
    k.arrow([[730, 372], [730, 320]], { label: 'Argo CD or kubectl', at: [742, 351], anchor: 'start' });
  } },

  layers: { size: [960, 400], about: 'An app passes six guards: its image, starting, running, connecting, being called, and time. Each guard refuses something else.', draw(k) {
    const steps = [
      ['Its image', 'Kyverno', ['Not signed by you', 'Unknown place', 'With a hole that', 'attackers use']],
      ['It starts', 'Kyverno', ['Privileged, or as root', 'With the node’s files', 'With files it', 'could change']],
      ['It runs', 'KubeArmor, Tetragon', ['Opens a shell', 'Installs a package', 'Runs a dropped tool', 'Reads credentials']],
      ['It connects', 'Network rules', ['To an app that it', 'doesn’t need', 'To the internet', 'To the cloud’s keys']],
      ['It’s called', 'Istio', ['By an unknown app', 'By an impostor with', 'the right labels', 'Without encryption']],
      ['Time passes', 'The watcher', ['A rule disappears', 'A new app isn’t', 'covered', 'A new hole is found']],
    ];
    k.put(`<path d="M20 92H940" stroke="${k.c.edge}" stroke-width="2"/>`);
    steps.forEach(([when, who, what], i) => {
      const x = 20 + i * 155, last = i === 5;
      k.words(x + 72, 48, when, { size: 16, weight: 600, anchor: 'middle' });
      k.put(`<circle cx="${x + 72}" cy="92" r="16" fill="${k.c.cyanBox}" stroke="${k.c.cyan}" stroke-width="2"/>`);
      k.words(x + 72, 97, i + 1, { size: 14, weight: 600, color: k.c.cyan, anchor: 'middle' });
      k.arrow([[x + 72, 108], [x + 72, 138]], { color: 'cyan' });
      k.box(x, 140, 145, 48, who.split(', ')[0], who.split(', ').slice(1).map(t => 'or ' + t), 'green');
      k.arrow([[x + 72, 188], [x + 72, 222]], { color: last ? 'amber' : 'red' });
      k.box(x, 224, 145, 124, '', [], last ? 'amber' : 'red');
      k.words(x + 72, 248, last ? 'tells you when' : 'refuses', { size: 12.5, weight: 600, color: last ? k.c.amber : k.c.red, anchor: 'middle' });
      k.lines(x + 72, 270, what, { size: 12.5, anchor: 'middle' }, 18);
    });
    k.words(480, 382, 'If one guard is missing or fooled, the next one still stands. That’s why there are several.', { size: 13.5, color: k.c.soft, anchor: 'middle' });
  } },

  diamond: { size: [960, 430], about: 'The diamond has eight sides. Each side has three levels: Baseline, Intermediary and Zero trust. The cluster has the level of its weakest side.', draw(k) {
    const names = ['Starting apps', 'Images', 'Vulnerabilities', 'Running apps', 'Network', 'Service identity', 'Permissions and secrets', 'Watching'];
    const got = [3, 2, 2, 1, 3, 2, 1, 2], tone = ['red', 'amber', 'cyan', 'green'];
    const cx = 330, cy = 215, at = (i, r) => { const a = (-112.5 + i * 45) * Math.PI / 180; return [cx + r * Math.cos(a), cy + r * Math.sin(a)].map(n => n.toFixed(1)).join(' '); };
    names.forEach((n, i) => {
      for (let l = 1; l <= 3; l++) {
        const a = 28 + l * 36, b = a - 34;
        k.put(`<path d="M${at(i, b)}L${at(i, a)}L${at(i + 1, a)}L${at(i + 1, b)}Z" fill="${l <= got[i] ? k.c[tone[got[i]]] : k.c.area}" fill-opacity="${l <= got[i] ? 0.75 : 1}" stroke="${k.c.page}" stroke-width="2"/>`);
      }
      const a = (-90 + i * 45) * Math.PI / 180, x = cx + 150 * Math.cos(a), y = cy + 150 * Math.sin(a);
      k.words(x, y + 5 + (i === 0 ? -8 : i === 4 ? 8 : 0), n, { size: 13.5, weight: 600, anchor: Math.abs(Math.cos(a)) < .1 ? 'middle' : Math.cos(a) > 0 ? 'start' : 'end' });
    });
    k.words(620, 92, 'Three levels', { size: 17, weight: 600 });
    [['amber', 'Baseline', 'The big holes are closed'], ['cyan', 'Intermediary', 'Only what each app needs'], ['green', 'Zero trust', 'Nothing is trusted because of where it is']].forEach(([c, t, s], i) => {
      k.put(`<rect x="620" y="${116 + i * 54}" width="16" height="16" rx="4" fill="${k.c[c]}"/>`);
      k.words(648, 129 + i * 54, t, { weight: 600 }); k.words(648, 148 + i * 54, s, { size: 13, color: k.c.soft });
    });
    k.box(620, 296, 310, 74, 'This cluster: Baseline', ['It has the level of its weakest sides:', 'Running apps, and Permissions and secrets'], 'amber');
  } },

  apply: { size: [960, 380], about: 'Applying: check that nothing changed since the preview, open everything with a temporary rule, add the rules, take the temporary rule away, and watch the apps for 40 seconds. If anything fails, everything is put back.', draw(k) {
    const s = [['Preview', ['tested against the', 'exact same rules']], ['Same cluster?', ['if anything changed,', 'it stops here']], ['Hold it open', ['a temporary rule', 'allows everything']], ['Add the rules', ['one by one, and', 'wait until they work']], ['Close', ['the temporary rule', 'goes, all at once']], ['Watch', ['every app, for', '40 seconds']]];
    s.forEach(([t, sub], i) => {
      const x = 20 + i * 157;
      k.words(x + 66, 34, i + 1, { size: 13, weight: 600, color: k.c.cyan, anchor: 'middle' });
      k.box(x, 46, 133, 88, t, sub, i === 0 ? '' : 'cyan');
      if (i < 5) k.arrow([[x + 133, 90], [x + 157, 90]], { color: 'cyan' });
      if (i > 1) k.arrow([[x + 66, 134], [x + 66, 204]], { no: false, color: 'red', dash: true });
    });
    k.box(334, 206, 584, 60, 'If anything fails, or an app stops working: everything is put back', 'and you hear which app, and why', 'red');
    k.box(20, 206, 290, 60, 'All is well', 'your rules are on, and Undo stays there', 'green');
    k.arrow([[938, 90], [951, 90], [951, 288], [165, 288], [165, 266]], { color: 'green' });
    k.lines(480, 326, ['Everything closes together, so no app is ever half cut off.', 'That matters most for the network, where rules also apply to apps that already run.'], { size: 13.5, color: k.c.soft, anchor: 'middle' }, 22);
  } },

  code: { size: [960, 560], about: 'From a click to a policy. The page calls the server, which calls the guard package. Workloads and Facts read the cluster. BuildPlan only computes a plan with a digest. Apply builds the same plan again, compares the digest, and writes. The record is saved, and the review compares it with the cluster later.', draw(k) {
    k.area(20, 20, 210, 520, 'internal/web'); k.area(260, 20, 460, 520, 'internal/guard'); k.area(750, 20, 190, 520, 'Your cluster');
    k.box(42, 62, 166, 76, 'Preview', ['app.js calls', '/api/plan'], 'cyan'); k.box(42, 304, 166, 76, 'Apply', ['/api/apply, with the', 'digest that you saw'], 'cyan'); k.box(42, 442, 166, 76, 'Check', ['also the watcher, and', 'diamondkube check'], 'cyan');
    k.box(286, 62, 180, 76, 'Workloads, Facts', ['what is there, and', 'who needs whom']); k.box(514, 62, 180, 76, 'BuildPlan', ['only computes: policies,', 'effect and digest'], 'green');
    k.box(286, 188, 408, 66, 'The files that write policies', 'rules, runtime, tetragon, deny, perapp, calico, mesh…');
    k.box(286, 304, 408, 76, 'Apply', ['builds the plan again, stops if the digest differs, writes,', 'waits until it works, and puts all back if not'], 'amber');
    k.box(286, 442, 180, 76, 'Review', ['what is missing', 'or changed'], 'green'); k.box(514, 442, 180, 76, 'Record', ['your answers and', 'the policies']);
    k.box(770, 62, 150, 76, 'Apps, services,', ['permissions, tools']); k.box(770, 304, 150, 76, 'Policies', ['with our label']);
    k.arrow([[208, 100], [286, 100]], { color: 'cyan' }); k.arrow([[466, 100], [514, 100]]); k.arrow([[604, 188], [604, 138]]);
    k.arrow([[845, 138], [845, 164], [376, 164], [376, 138]], { dash: true }); k.words(735, 157, 'reads', { size: 12.5, color: k.c.soft, anchor: 'middle' });
    k.arrow([[208, 342], [286, 342]], { color: 'cyan' }); k.arrow([[694, 342], [770, 342]], { color: 'amber', label: 'writes' });
    k.arrow([[604, 380], [604, 442]], { label: 'saves', at: [616, 403], anchor: 'start' }); k.arrow([[514, 480], [466, 480]]); k.arrow([[208, 480], [286, 480]], { color: 'cyan' });
    k.arrow([[845, 380], [845, 418], [376, 418], [376, 442]], { dash: true });
  } },

  connections: { size: [960, 500], about: 'With deny by default, only four connections are open: visitors through the gateway to the storefront, the storefront to checkout, a connection you opened from the old worker to checkout, and checkout to one website through the egress gateway. Everything else is refused.', draw(k) {
    k.area(180, 20, 590, 460, 'Your cluster: everything is refused, unless it’s drawn here');
    k.box(20, 96, 130, 66, 'Visitors', 'shop.example.com');
    k.box(214, 96, 140, 66, 'Gateway', 'lets visitors in', 'cyan');
    k.box(414, 96, 140, 66, 'storefront', 'port 8080', 'green');
    k.box(414, 236, 140, 66, 'checkout-api', 'port 8080', 'green');
    k.box(214, 236, 140, 66, 'legacy-worker', 'you opened this one', 'green');
    k.box(604, 236, 140, 66, 'Egress gateway', 'knows sites by name', 'cyan');
    k.box(808, 236, 132, 66, 'Payment site', 'api.example.com');
    k.arrow([[150, 129], [214, 129]], { color: 'cyan', label: '①', at: [172, 119] });
    k.arrow([[354, 129], [414, 129]], { color: 'cyan' });
    k.arrow([[484, 162], [484, 236]], { color: 'green', label: '②', at: [500, 204] });
    k.arrow([[354, 269], [414, 269]], { color: 'green', label: '③', at: [384, 259] });
    k.arrow([[554, 269], [604, 269]], { color: 'cyan', label: '④', at: [579, 259] });
    k.arrow([[744, 269], [808, 269]], { color: 'cyan' });
    k.box(214, 376, 140, 66, 'A new app', 'nobody knows it yet', 'amber');
    k.box(808, 376, 132, 66, 'Anywhere else', 'on the internet');
    k.arrow([[284, 376], [284, 340], [450, 340], [450, 314]], { no: true });
    k.arrow([[518, 302], [518, 409], [792, 409]], { no: true, label: 'refused: data can’t leave', at: [655, 399] });
    k.arrow([[85, 162], [85, 200], [398, 200], [398, 246], [404, 246]], { no: true, label: 'refused: around the gateway', at: [300, 192] });
  } },

  mesh: { size: [960, 400], about: 'Opening a connection in and out of Istio’s mesh. Between two apps in the mesh, the caller proves who it is. From outside the mesh, one port accepts unencrypted calls, limited by the network rule. From the mesh to outside, the network rule decides.', draw(k) {
    k.area(20, 20, 560, 270, 'In Istio’s mesh', 'cyan'); k.area(620, 20, 320, 270, 'Outside the mesh');
    k.box(50, 70, 150, 62, 'App A', 'own identity', 'cyan'); k.box(396, 70, 150, 62, 'App B', 'own identity', 'cyan');
    k.box(396, 196, 150, 62, 'App C', 'own identity', 'cyan'); k.box(50, 196, 150, 62, 'App D', 'own identity', 'cyan');
    k.box(760, 196, 150, 62, 'Old app', 'no identity'); k.box(760, 70, 150, 62, 'Another app', 'no identity');
    k.arrow([[200, 101], [396, 101]], { color: 'green', label: ['① encrypted, and', 'the caller is checked'], at: [298, 76] });
    k.arrow([[760, 227], [546, 227]], { color: 'amber', label: ['② not encrypted,', 'only this port'], at: [690, 200] });
    k.arrow([[546, 101], [760, 101]], { label: '③ network rule only', at: [690, 91] });
    k.arrow([[200, 227], [378, 227]], { no: true, label: ['the door for ② is', 'not for the mesh'], at: [288, 200] });
    k.lines(480, 326, ['You pick two sides and a port. DiamondKube writes the network rules and Istio’s rules for both,', 'and says next to the connection what it can’t promise, such as encryption in ②.'], { size: 13.5, color: k.c.soft, anchor: 'middle' }, 22);
  } },

  egress: { size: [960, 380], about: 'The egress gateway. The allowed app calls a website by name. Istio sends the call to the gateway, which checks who calls and passes the encrypted connection on. Going around the gateway is refused, and so is another app.', draw(k) {
    k.area(20, 20, 710, 340, 'Your cluster');
    k.box(48, 76, 170, 70, 'checkout-api', 'may use the website', 'green'); k.box(48, 226, 170, 70, 'Its neighbour', 'may not', 'amber');
    k.box(420, 112, 270, 146, 'Egress gateway', ['in diamondkube-egress', '', 'Is it checkout-api?', 'Is it api.example.com, port 443?'], 'cyan');
    k.box(780, 150, 160, 70, 'api.example.com', 'on the internet');
    k.arrow([[218, 111], [320, 111], [320, 150], [420, 150]], { color: 'green', label: ['encrypted, its', 'own identity'], at: [268, 87] });
    k.arrow([[218, 261], [320, 261], [320, 222], [404, 222]], { no: true, label: ['another', 'identity'], at: [268, 280] });
    k.arrow([[690, 185], [780, 185]], { color: 'green' });
    k.arrow([[133, 76], [133, 60], [860, 60], [860, 134]], { no: true, label: 'straight to its address: the network rule refuses it', at: [480, 52] });
    k.words(375, 336, 'The gateway passes the connection on. It can’t read what’s inside.', { size: 13.5, color: k.c.soft, anchor: 'middle' });
  } },

  watching: { size: [960, 370], about: 'The watcher compares the cluster with your saved setup every minute and hears about blocked attacks. It sends Slack or email messages, or Prometheus alerts. Prometheus also notices when the watcher itself stops.', draw(k) {
    k.area(20, 20, 660, 330, 'Your cluster');
    k.box(48, 66, 190, 66, 'Policies and apps', 'as they are now'); k.box(48, 158, 190, 66, 'KubeArmor, Tetragon', 'attacks blocked'); k.box(48, 250, 190, 66, 'Your scanner', 'new vulnerabilities');
    k.box(316, 142, 170, 98, 'The watcher', ['compares with your', 'saved setup, each', 'minute. Only reads'], 'cyan');
    k.box(516, 258, 140, 66, 'Prometheus', 'optional', 'amber');
    for (const [y, to] of [[99, 168], [191, 191], [283, 214]]) k.arrow([[238, y], [277, y], [277, to], [316, to]]);
    k.box(770, 86, 170, 66, 'Slack or email', 'one message, not ten', 'green'); k.box(770, 258, 170, 66, 'Your on-call team', 'through Alertmanager', 'green');
    k.arrow([[486, 170], [630, 170], [630, 119], [770, 119]], { color: 'green', label: 'protection is gone', at: [500, 162], anchor: 'start' });
    k.arrow([[656, 291], [770, 291]], { color: 'amber' });
    k.arrow([[586, 258], [586, 214], [486, 214]], { color: 'amber', dash: true, label: ['are you', 'still there?'], at: [595, 232], anchor: 'start' });
  } },

  learning: { size: [960, 380], about: 'The learner hears from Hubble Relay who connects to whom, and compares that with the apps’ settings. It shows connections that no setting mentions, and jobs that have not run yet. You allow what you recognise, and the rest is closed.', draw(k) {
    k.area(20, 20, 420, 340, 'Your cluster');
    k.box(48, 64, 150, 62, 'writer', 'address in a Secret'); k.box(262, 64, 150, 62, 'ledger', 'port 7070'); k.arrow([[198, 95], [262, 95]]);
    k.box(48, 164, 150, 62, 'A nightly job', 'runs at 3 o’clock'); k.arrow([[198, 195], [230, 195], [230, 112], [262, 112]], { dash: true });
    k.box(48, 270, 364, 62, 'Your network', 'Cilium or Calico sees every connection', 'green');
    k.arrow([[337, 126], [337, 270]], { color: 'green', label: 'reports', at: [346, 202], anchor: 'start' });
    k.box(510, 262, 180, 78, 'The learner', ['who, to whom, on', 'how many days'], 'cyan'); k.arrow([[412, 301], [510, 301]], { color: 'cyan' });
    k.box(510, 64, 180, 78, 'Your apps’ settings', ['what we can', 'already explain']);
    k.box(510, 172, 180, 58, 'Compare', [], 'cyan'); k.arrow([[600, 142], [600, 172]]); k.arrow([[600, 262], [600, 230]], { color: 'cyan' });
    k.box(764, 64, 176, 62, 'Not in a setting', 'you allow it, or not', 'amber'); k.box(764, 170, 176, 62, 'Hasn’t run yet', 'keep listening', 'amber'); k.box(764, 276, 176, 62, 'Refused', 'forgotten, or an attack', 'red');
    for (const y of [95, 201, 307]) k.arrow([[690, 201], [727, 201], [727, y], [764, y]]);
  } },

  gitops: { size: [960, 350], about: 'Export writes files, you review and commit them, and Argo CD keeps the cluster like the repository. If someone deletes a rule in the cluster, Argo CD puts it back.', draw(k) {
    k.box(20, 60, 160, 74, 'DiamondKube', 'export', 'cyan'); k.box(250, 60, 170, 74, 'A folder', 'policies, fixes, watcher'); k.box(530, 60, 170, 74, 'Your repository', 'the version to trust', 'green'); k.box(775, 60, 165, 74, 'Argo CD', 'or kubectl apply -k', 'cyan');
    k.arrow([[180, 97], [250, 97]], { color: 'cyan', label: 'writes' }); k.arrow([[420, 97], [530, 97]], { label: ['you look,', 'then commit'], at: [474, 72] }); k.arrow([[700, 97], [775, 97]], { color: 'green', label: 'reads' });
    k.area(270, 206, 670, 124, 'Your cluster');
    k.box(300, 244, 180, 62, 'Someone', 'deletes a rule', 'amber'); k.box(560, 244, 180, 62, 'The rule', 'is missing', 'red');
    k.arrow([[480, 275], [560, 275]], { color: 'amber' }); k.arrow([[855, 134], [855, 275], [740, 275]], { color: 'green', label: 'puts it back', at: [846, 236], anchor: 'end' });
    k.box(20, 238, 200, 74, 'diamondkube check', ['says what’s missing,', 'every night if you like'], 'cyan'); k.arrow([[270, 275], [220, 275]]);
  } },
};

fs.mkdirSync(out, { recursive: true });
for (const [name, d] of Object.entries(DIAGRAMS)) for (const [theme, c] of Object.entries(THEMES)) {
  const k = kit(c), [w, h] = d.size;
  d.draw(k);
  fs.writeFileSync(path.join(out, `${name}-${theme}.svg`), `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="${esc(d.about)}" font-family="-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Helvetica,Arial,sans-serif">
<title>${esc(d.about)}</title>
<rect width="${w}" height="${h}" rx="12" fill="${c.page}"/>
${k.el.join('\n')}
</svg>
`);
}
