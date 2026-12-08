#!/usr/bin/env bash
# Build the browser version of the app and put it where the server embeds it
# (crates/fileshare-server/static/app). Commit the result with UI changes.
set -euo pipefail
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$APP_DIR/../../crates/fileshare-server/static/app"
cd "$APP_DIR"
node_modules/.bin/vite build --mode web
rm -rf "$OUT"
mkdir -p "$OUT"
cp -R dist-web/. "$OUT/"
echo "web app copied to $OUT"
