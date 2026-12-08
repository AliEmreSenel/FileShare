#!/usr/bin/env bash
# Build the FileShare iOS app on Linux with xtool and, with --install, put it
# on the USB-connected iPhone. Tauri's iOS project generator needs macOS, so
# this uses the SwiftPM package in apps/desktop/ios instead:
#   1. cross-compile the app's Rust library (ios-linux.sh --rust-only),
#   2. copy Tauri's and the plugins' Swift sources from the cargo registry,
#   3. `xtool dev build` (or `xtool dev run` to install).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
IOS_DIR="$APP_DIR/ios"
TAURI_DIR="$APP_DIR/src-tauri"
INSTALL=0
CONFIG=Release
for arg in "$@"; do
  case "$arg" in
    --install) INSTALL=1 ;;
    --debug) CONFIG=Debug ;;
    -h|--help) echo "Usage: $(basename "$0") [--install] [--debug]"; exit 0 ;;
    *) echo "unknown option $arg" >&2; exit 2 ;;
  esac
done

FLAGS=()
[[ "$CONFIG" == Debug ]] && FLAGS+=(--debug)
"$SCRIPT_DIR/ios-linux.sh" --rust-only "${FLAGS[@]}"

TARGET_DIR="${CARGO_TARGET_DIR:-$TAURI_DIR/target}"
PROFILE=release
[[ "$CONFIG" == Debug ]] && PROFILE=debug
# A wrapping crate (IOS_RUST_MANIFEST) names its library IOS_RUST_LIB; the
# Swift package links it under the app's own name.
MANIFEST="${IOS_RUST_MANIFEST:-$TAURI_DIR/Cargo.toml}"
LIB="$TARGET_DIR/aarch64-apple-ios/$PROFILE/${IOS_RUST_LIB:-libfileshare_desktop_lib.a}"
mkdir -p "$IOS_DIR/RustLib"
cp -f "$LIB" "$IOS_DIR/RustLib/libfileshare_desktop_lib.a"

# Swift sources of the exact crate versions the Rust library was built with.
crate_dir() {
  (cd "$(dirname "$MANIFEST")" && cargo metadata --manifest-path "$MANIFEST" --format-version 1 --filter-platform aarch64-apple-ios) \
    | python3 -c "import json,sys; m=json.load(sys.stdin); print(next(p['manifest_path'] for p in m['packages'] if p['name']==sys.argv[1]).rsplit('/',1)[0])" "$1"
}
vendor() { # <name> <source dir>
  rm -rf "$IOS_DIR/Vendor/$1"
  mkdir -p "$IOS_DIR/Vendor/$1"
  cp -R "$2/." "$IOS_DIR/Vendor/$1/"
}
vendor Tauri "$(crate_dir tauri)/mobile/ios-api/Sources/Tauri"
vendor TauriPluginDialog "$(crate_dir tauri-plugin-dialog)/ios/Sources"
vendor TauriPluginNotification "$(crate_dir tauri-plugin-notification)/ios/Sources"

cd "$IOS_DIR"
if [[ "$INSTALL" -eq 1 ]]; then
  xtool dev run --configuration "$(echo "$CONFIG" | tr '[:upper:]' '[:lower:]')"
else
  xtool dev build --configuration "$(echo "$CONFIG" | tr '[:upper:]' '[:lower:]')"
fi
