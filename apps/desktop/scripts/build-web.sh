#!/usr/bin/env bash
# Build the web app: FileShare's engine as WebAssembly, and the page around it.
# The server takes the result (crates/fileshare-server/static/app) when it's
# built after this. Needs clang, and the target
# `rustup target add wasm32-wasip1-threads`.
set -euo pipefail
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$APP_DIR/../.."
OUT="$ROOT/crates/fileshare-server/static/app"
TARGET=wasm32-wasip1-threads
cd "$ROOT"
cargo build --release --locked -p fileshare-web --target "$TARGET"
cp "${CARGO_TARGET_DIR:-target}/$TARGET/release/fileshare_web.wasm" "$APP_DIR/src/web/fileshare.wasm"
cd "$APP_DIR"
node_modules/.bin/vite build --mode web
gzip -9n dist-web/assets/*.{wasm,js,css}
rm -rf "$OUT"
mkdir -p "$OUT"
cp -R dist-web/. "$OUT/"
echo "web app copied to $OUT"
