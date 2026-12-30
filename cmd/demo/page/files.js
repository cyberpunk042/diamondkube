'use strict';
// Files in memory, for a Go program in a browser. Go asks for them the way it asks Node.js, with a callback as
// the last argument. Nothing here touches your computer, and everything is gone when you close the page.

const HOME = '/home/demo';

globalThis.fs = (() => {
  const constants = { O_RDONLY: 0, O_WRONLY: 1, O_RDWR: 2, O_CREAT: 64, O_EXCL: 128, O_TRUNC: 512, O_APPEND: 1024, O_DIRECTORY: 65536 };
  const DIR = 0o040000, FILE = 0o100000;
  const nodes = new Map(); // by path: { dir, mode, data, at, id }
  const open = new Map(); // by number: { node, at, append }
  let ids = 1, numbers = 100;
  const node = (dir, mode) => ({ dir, mode: mode & 0o777, data: new Uint8Array(0), at: Date.now(), id: ids++ });
  for (const p of ['/', '/home', HOME, '/tmp']) nodes.set(p, node(true, 0o755));

  const err = code => Object.assign(new Error(code), { code });
  const full = p => {
    const out = [];
    for (const x of (p.startsWith('/') ? p : HOME + '/' + p).split('/')) { if (x === '..') out.pop(); else if (x && x !== '.') out.push(x); }
    return '/' + out.join('/');
  };
  const parent = p => p.slice(0, p.lastIndexOf('/')) || '/';
  const get = p => { const n = nodes.get(full(p)); if (!n) throw err('ENOENT'); return n; };
  const add = (p, n) => { const up = nodes.get(parent(p)); if (!up) throw err('ENOENT'); if (!up.dir) throw err('ENOTDIR'); nodes.set(p, n); };
  const inside = p => [...nodes.keys()].filter(k => k !== p && parent(k) === p);
  const file = fd => { const f = open.get(fd); if (!f) throw err('EBADF'); return f; };
  const stat = n => ({
    dev: 1, ino: n.id, mode: (n.dir ? DIR : FILE) | n.mode, nlink: 1, uid: 1000, gid: 1000, rdev: 0, size: n.data.length, blksize: 4096, blocks: Math.ceil(n.data.length / 512),
    atimeMs: n.at, mtimeMs: n.at, ctimeMs: n.at, isDirectory: () => n.dir,
  });
  const resize = (n, size) => { const d = new Uint8Array(size); d.set(n.data.subarray(0, size)); n.data = d; n.at = Date.now(); };
  const line = { 1: '', 2: '' }; // what the program prints, until its line is complete
  const print = (fd, b) => {
    const all = (line[fd] + new TextDecoder().decode(b)).split('\n');
    line[fd] = all.pop();
    for (const l of all) console.log(l);
  };

  const does = {
    open(p, flags, mode) {
      p = full(p);
      let n = nodes.get(p);
      if (n && flags & constants.O_CREAT && flags & constants.O_EXCL) throw err('EEXIST');
      if (!n) { if (!(flags & constants.O_CREAT)) throw err('ENOENT'); add(p, n = node(false, mode)); }
      if (flags & constants.O_DIRECTORY && !n.dir) throw err('ENOTDIR');
      if (n.dir && flags & 3) throw err('EISDIR');
      if (flags & constants.O_TRUNC) resize(n, 0);
      open.set(++numbers, { node: n, at: 0, append: !!(flags & constants.O_APPEND) });
      return numbers;
    },
    close(fd) { file(fd); open.delete(fd); },
    read(fd, b, offset, length, position) {
      const f = file(fd), from = position ?? f.at;
      if (f.node.dir) throw err('EISDIR');
      const part = f.node.data.subarray(from, from + length);
      b.set(part, offset);
      if (position == null) f.at += part.length;
      return part.length;
    },
    write(fd, b, offset, length, position) {
      if (fd === 1 || fd === 2) { print(fd, b.subarray(offset, offset + length)); return length; }
      const f = file(fd), from = f.append ? f.node.data.length : position ?? f.at;
      if (from + length > f.node.data.length) resize(f.node, from + length);
      f.node.data.set(b.subarray(offset, offset + length), from);
      f.node.at = Date.now();
      if (position == null) f.at = from + length;
      return length;
    },
    stat: p => stat(get(p)),
    lstat: p => stat(get(p)),
    fstat: fd => stat(fd < 3 ? node(false, 0o600) : file(fd).node),
    mkdir(p, mode) { p = full(p); if (nodes.has(p)) throw err('EEXIST'); add(p, node(true, mode)); },
    readdir(p) { if (!get(p).dir) throw err('ENOTDIR'); return inside(full(p)).map(k => k.slice(k.lastIndexOf('/') + 1)); },
    unlink(p) { if (get(p).dir) throw err('EISDIR'); nodes.delete(full(p)); },
    rmdir(p) { if (!get(p).dir) throw err('ENOTDIR'); p = full(p); if (inside(p).length) throw err('ENOTEMPTY'); nodes.delete(p); },
    rename(a, b) {
      const n = get(a); a = full(a); b = full(b);
      if (nodes.get(b)?.dir && inside(b).length) throw err('ENOTEMPTY');
      for (const k of [...nodes.keys()].filter(k => k.startsWith(a + '/'))) { nodes.set(b + k.slice(a.length), nodes.get(k)); nodes.delete(k); }
      nodes.delete(a); add(b, n);
    },
    truncate(p, size) { resize(get(p), size); },
    ftruncate(fd, size) { resize(file(fd).node, size); },
    chmod(p, mode) { get(p).mode = mode & 0o777; },
    fchmod(fd, mode) { file(fd).node.mode = mode & 0o777; },
    utimes(p, _, m) { get(p).at = m * 1000; },
    fsync() {}, chown() {}, fchown() {}, lchown() {},
    link() { throw err('ENOSYS'); }, symlink() { throw err('ENOSYS'); }, readlink() { throw err('EINVAL'); },
  };
  const api = { constants, writeSync(fd, b) { print(fd, b); return b.length; } };
  for (const [name, f] of Object.entries(does)) {
    api[name] = (...a) => {
      const done = a.pop();
      let v;
      try { v = f(...a); } catch (e) { if (!e.code) throw e; done(e); return; }
      done(null, v);
    };
  }
  // saved lists what the program wrote into its folder, for you to download.
  api.saved = () => [...nodes].filter(([p, n]) => !n.dir && p.startsWith(HOME + '/') && !p.endsWith('/kubeconfig'))
    .map(([p, n]) => ({ name: p.slice(HOME.length + 1), data: n.data.slice(), run: !!(n.mode & 0o100) }));
  return api;
})();

globalThis.process = {
  getuid: () => 1000, getgid: () => 1000, geteuid: () => 1000, getegid: () => 1000, getgroups: () => [1000], pid: 1, ppid: 0,
  umask: () => 0o022, cwd: () => HOME, chdir() { throw Object.assign(new Error('ENOSYS'), { code: 'ENOSYS' }); },
};
