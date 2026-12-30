module.exports = {
  content: ['../internal/web/static/*.{html,js}', '../cmd/demo/page/demo.js'],
  theme: { extend: {
    fontFamily: {
      sans: ['Inter', 'system-ui', 'sans-serif'],
      mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
    },
    colors: { obsidian: { 950: '#05080f', 900: '#0a0f1c', 850: '#0f1629', 800: '#151e34', 700: '#1e2943' } },
  } },
}
