// The browser code is hand-written and has no framework to catch a typo.
// Only rules that catch real bugs (a name that doesn't exist, a function
// shadowed before use), never style: the files are read by people.
// The page loads eight scripts into one global scope, so each static file
// is checked on its own: names defined in another file are declared as
// globals below, never checked for use. Linting them together would
// double-report the same name.
import globals from 'globals'

const shared = {
  // app.js, loaded last, defines the state and the helpers every part uses.
  state: 'writable', FIRST_CHOICES: 'readonly', STEPS: 'readonly', NEXT: 'readonly',
  STRICT: 'readonly', NETWORK: 'readonly', MESH: 'readonly', IMAGES: 'readonly',
  EXPLOITED: 'readonly', token: 'readonly', $: 'readonly', esc: 'readonly',
  count: 'readonly', request: 'readonly', call: 'readonly', run: 'readonly',
  go: 'readonly', render: 'readonly', chip: 'readonly', panel: 'readonly',
  // The parts, loaded before app.js.
  ask: 'readonly', denies: 'readonly', live: 'readonly', isDoor: 'readonly',
  sameWay: 'readonly', ANYONE: 'readonly', OUTSIDE: 'readonly', appOf: 'readonly',
  sameLink: 'readonly', isAllowed: 'readonly', sitesAt: 'readonly', loadLearned: 'readonly',
  learn: 'readonly', answers: 'readonly',
}

const bugRules = {
  'no-undef': 'error',
  'no-unused-vars': ['error', { args: 'none', varsIgnorePattern: '^_' }],
  'no-redeclare': 'error',
  'no-dupe-keys': 'error',
  'no-dupe-args': 'error',
  'no-unreachable': 'error',
  'no-constant-condition': 'error',
  'no-self-assign': 'error',
  'no-empty': 'error',
}

export default [
  {
    ignores: ['node_modules/**', 'dist/**', 'shots/**', '.worktrees/**'],
  },
  {
    // The tests in ui/ are CommonJS, run with Node. Files in this folder
    // (ui/*.js) are matched from here, in ui/. Their page.evaluate() calls
    // inject browser code into the page, so the page's globals (state,
    // call, document, ...) are declared here too, as read-only.
    files: ['*.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'commonjs',
      globals: { ...globals.node, ...globals.browser, ...shared },
    },
    rules: bugRules,
  },
  {
    // The page and the demo are loaded into one global scope by the browser.
    // Patterns are relative to this file, in ui/.
    // Note: eslint runs from ui/ and ignores files outside its base path,
    // so these two globs only fire when eslint is run from the repository
    // root. The `npm run lint` script therefore lints ui/*.js, and the
    // static files are linted the same way with --config from the root.
    files: ['../internal/web/static/*.js', '../cmd/demo/page/*.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'script',
      globals: { ...globals.browser, ...shared },
    },
    rules: bugRules,
  },
]
