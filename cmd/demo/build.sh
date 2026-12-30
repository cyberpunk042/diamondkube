#!/bin/sh
# Builds the browser demo into a folder: DiamondKube's own page, our scripts around it, and the program itself.
# usage: cmd/demo/build.sh FOLDER
set -eu
out=${1:?say which folder to write to}
cd "$(dirname "$0")/../.."
mkdir -p "$out"
release/licenses.sh "$out/LICENSES.txt"
version=$(git rev-parse --short=12 HEAD 2>/dev/null || echo local)
GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' -o "$out/demo.wasm" ./cmd/demo
gzip -9 -n -c "$out/demo.wasm" > "$out/demo.wasm.gz" # GitHub Pages doesn't make this kind of file smaller itself
rm "$out/demo.wasm"
cp internal/web/static/* cmd/demo/page/*.js "$out/"
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$out/"
# The same rules as the program sends, and leave to run what we built. So the page can't send anything elsewhere.
policy="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'"
sed -e "s|<meta charset=\"UTF-8\">|&\n  <meta http-equiv=\"Content-Security-Policy\" content=\"$policy\">\n  <script src=\"demo.js?$version\"></script>|" \
  -e "s|src=\"\([a-z]*\.js\)\"|src=\"\1?$version\"|; s|href=\"app.css\"|href=\"app.css?$version\"|" \
  -e 's|<title>DiamondKube</title>|<title>DiamondKube: try it in your browser</title>|' internal/web/static/index.html > "$out/index.html"
grep -q 'demo.js' "$out/index.html" || { echo "the page has changed, so the demo's script isn't in it" >&2; exit 1; }
