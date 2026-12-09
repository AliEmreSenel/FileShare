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
VENDOR_ONLY=0
CONFIG=Release
for arg in "$@"; do
  case "$arg" in
    --install) INSTALL=1 ;;
    --debug) CONFIG=Debug ;;
    --fast) export IOS_CARGO_PROFILE=ios-dev ;;
    # Only fill Vendor/ (SwiftPM checks every target's path, so even the
    # share extension alone needs it; CI builds that on macOS).
    --vendor-only) VENDOR_ONLY=1 ;;
    -h|--help) echo "Usage: $(basename "$0") [--install] [--debug] [--fast] [--vendor-only]"; exit 0 ;;
    *) echo "unknown option $arg" >&2; exit 2 ;;
  esac
done

# A wrapping crate (IOS_RUST_MANIFEST) names its library IOS_RUST_LIB; the
# Swift package links it under the app's own name.
MANIFEST="${IOS_RUST_MANIFEST:-$TAURI_DIR/Cargo.toml}"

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
[[ "$VENDOR_ONLY" -eq 1 ]] && exit 0

FLAGS=()
[[ "$CONFIG" == Debug ]] && FLAGS+=(--debug)
"$SCRIPT_DIR/ios-linux.sh" --rust-only "${FLAGS[@]}"

TARGET_DIR="${CARGO_TARGET_DIR:-$TAURI_DIR/target}"
PROFILE=release
[[ "$CONFIG" == Debug ]] && PROFILE=debug
[[ -n "${IOS_CARGO_PROFILE:-}" ]] && PROFILE="$IOS_CARGO_PROFILE"
LIB="$TARGET_DIR/aarch64-apple-ios/$PROFILE/${IOS_RUST_LIB:-libfileshare_desktop_lib.a}"
mkdir -p "$IOS_DIR/RustLib"
cp -f "$LIB" "$IOS_DIR/RustLib/libfileshare_desktop_lib.a"

cd "$IOS_DIR"
if [[ "$INSTALL" -eq 1 ]]; then
  # Signing and installing talk to Apple and the phone; on a flaky
  # connection retry just this step, never the build before it.
  for attempt in 1 2 3; do
    xtool dev run --configuration "$(echo "$CONFIG" | tr '[:upper:]' '[:lower:]')" && break
    [[ $attempt -eq 3 ]] && exit 1
    echo "install failed; retrying ($attempt/3)" >&2
    sleep 3
  done
else
  xtool dev build --configuration "$(echo "$CONFIG" | tr '[:upper:]' '[:lower:]')"
fi
