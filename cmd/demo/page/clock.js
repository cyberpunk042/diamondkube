'use strict';
// A clock that hurries while nothing happens. DiamondKube often waits: for policies to load, or 40 seconds to see
// that your apps still work. Go only asks the browser to wake it when it has nothing left to do. So a wait here
// takes a tenth, and the clock then jumps ahead by the rest. For the program, the full time went by.

const FASTER = 10;

(() => {
  let ahead = 0; // milliseconds
  const now = performance.now.bind(performance), later = setTimeout.bind(globalThis), Real = Date;
  Object.defineProperty(performance, 'now', { value: () => now() + ahead });
  globalThis.Date = class extends Real {
    constructor(...a) { if (a.length) super(...a); else super(Real.now() + ahead); }
    static now() { return Real.now() + ahead; }
  };
  globalThis.setTimeout = (f, ms = 0) => {
    const from = now();
    return later(() => { ahead += Math.max(0, ms - (now() - from)); f(); }, ms / FASTER);
  };
})();
