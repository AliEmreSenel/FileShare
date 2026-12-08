#!/usr/bin/env bash
# Build, optionally sign, and package the FileShare iOS app from Linux using xtool-rs.
# See docs/BUILDING.md for full prerequisites (Darwin Swift SDK, Swift toolchain, signing).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TAURI_DIR="$APP_DIR/src-tauri"
APPLE_DIR="$TAURI_DIR/gen/apple"

CONFIG="${IOS_CONFIGURATION:-Release}"
OUT_DIR="${IOS_OUT_DIR:-$APP_DIR/dist-ios}"
SIGN_FLAG=""
INSTALL_FLAG=""

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --debug        Build Debug configuration (default: Release)
  --sign         Sign the .app/.ipa using saved xtool credentials & provisioning profile
  --install      Install onto a connected iOS device via usbmuxd (implies --sign)
  --out <dir>    Output directory for .app / .ipa (default: apps/desktop/dist-ios)
  --rust-only    Only cross-compile the Rust static library (aarch64-apple-ios)
  -h, --help     Show this help
EOF
}

RUST_ONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug) CONFIG="Debug"; shift ;;
    --sign) SIGN_FLAG="--sign"; shift ;;
    --install) SIGN_FLAG="--sign"; INSTALL_FLAG="--install"; shift ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --rust-only) RUST_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v xtool >/dev/null 2>&1; then
  echo "error: xtool not found in PATH or ~/.cargo/bin" >&2
  exit 1
fi

if ! rustup target list --installed | grep -qx "aarch64-apple-ios"; then
  echo "error: Rust target aarch64-apple-ios is not installed. Run:" >&2
  echo "  rustup target add aarch64-apple-ios" >&2
  exit 1
fi

echo "==> Checking xtool environment"
xtool setup || true

SDK_PATH="$(xtool xcrun --sdk iphoneos --show-sdk-path)"
if [[ -z "$SDK_PATH" || ! -d "$SDK_PATH" ]]; then
  echo "error: iPhoneOS SDK not found. Run: xtool sdk install /path/to/Xcode.xip" >&2
  exit 1
fi
echo "==> Using iPhoneOS SDK: $SDK_PATH"

# Ensure xtool's Xcode compatibility symlinks (xcodebuild, xcrun, cc, actool, ...) exist beside xtool.
XTOOL_BIN_DIR="$(dirname "$(command -v xtool)")"
if [[ ! -x "$XTOOL_BIN_DIR/xcodebuild" ]]; then
  echo "==> Installing xtool Xcode tool symlinks into $XTOOL_BIN_DIR"
  xtool install-links
fi
export PATH="$XTOOL_BIN_DIR:$PATH"

# Configure C/linker environment for Rust crates targeting aarch64-apple-ios (e.g. ring, blake3, sqlite/zstd).
CLANG_BIN="$(xtool xcrun --sdk iphoneos --find clang 2>/dev/null || command -v clang)"
AR_BIN="$(command -v llvm-ar || command -v ar)"

# A fixed place: cargo keys its build cache on the compiler and linker
# paths, so a fresh temp dir per run would rebuild every crate every time.
WRAPPER_DIR="${CARGO_TARGET_DIR:-$TAURI_DIR/target}/ios-toolchain"
mkdir -p "$WRAPPER_DIR"

# Use the Darwin SDK bundle's ld64.lld (the distro's lld may be too old for
# the SDK's .tbd files).
SDK_BUNDLE="${SDK_PATH%%/Developer/Platforms/*}"
LLD_FLAG=""
if [[ -x "$SDK_BUNDLE/toolset/bin/ld64.lld" ]]; then
  LLD_FLAG="--ld-path=$SDK_BUNDLE/toolset/bin/ld64.lld"
fi
cat > "$WRAPPER_DIR/ios-cc.new" <<EOF
#!/usr/bin/env bash
# ld64.lld links Mach-O; some dependencies also build a cdylib for iOS.
exec "$CLANG_BIN" -target arm64-apple-ios15.0 -isysroot "$SDK_PATH" $LLD_FLAG "\$@"
EOF
# Only replace it when it changed, so its timestamp stays put too.
if cmp -s "$WRAPPER_DIR/ios-cc.new" "$WRAPPER_DIR/ios-cc"; then
  rm -f "$WRAPPER_DIR/ios-cc.new"
else
  mv -f "$WRAPPER_DIR/ios-cc.new" "$WRAPPER_DIR/ios-cc"
fi
chmod +x "$WRAPPER_DIR/ios-cc"

export CC_aarch64_apple_ios="$WRAPPER_DIR/ios-cc"
export CXX_aarch64_apple_ios="$WRAPPER_DIR/ios-cc"
export AR_aarch64_apple_ios="$AR_BIN"
export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER="$WRAPPER_DIR/ios-cc"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"

# xtool's links put `cc`, `clang` and friends first on PATH; build scripts and
# proc macros run on this Linux host and must use the host compiler.
HOST_CC="${HOST_CC:-/usr/bin/cc}"
HOST_CXX="${HOST_CXX:-/usr/bin/c++}"
HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
HOST_ENV="$(echo "$HOST_TRIPLE" | tr '[:lower:]-' '[:upper:]_')"
export "CARGO_TARGET_${HOST_ENV}_LINKER=$HOST_CC"
export "CC_${HOST_TRIPLE//-/_}=$HOST_CC" "CXX_${HOST_TRIPLE//-/_}=$HOST_CXX"
export HOST_CC HOST_CXX

echo "==> Building web frontend"
cd "$APP_DIR"
bun run build

echo "==> Building Rust staticlib for aarch64-apple-ios ($CONFIG)"
CARGO_PROFILE_FLAG=""
if [[ -n "${IOS_CARGO_PROFILE:-}" ]]; then
  CARGO_PROFILE_FLAG="--profile $IOS_CARGO_PROFILE"
elif [[ "$CONFIG" == "Release" ]]; then
  CARGO_PROFILE_FLAG="--release"
fi
# Only the static library is linked into the app; the cdylib would need a
# Mach-O linker on this host.
# IOS_RUST_MANIFEST / IOS_CARGO_FEATURES let a crate wrapping this app (one
# that adds daemon extensions) be built the same way.
# Run from the crate's directory so its .cargo/config.toml applies.
MANIFEST="${IOS_RUST_MANIFEST:-$TAURI_DIR/Cargo.toml}"
cd "$(dirname "$MANIFEST")"
cargo rustc --manifest-path "$MANIFEST" \
  --target aarch64-apple-ios \
  --lib \
  --crate-type staticlib \
  --features "${IOS_CARGO_FEATURES:-custom-protocol}" \
  $CARGO_PROFILE_FLAG \
  -- --print native-static-libs

if [[ "$RUST_ONLY" -eq 1 ]]; then
  echo "==> Rust staticlib build complete (--rust-only)"
  exit 0
fi

# Generate Tauri Apple Xcode project if not already present.
if ! compgen -G "$APPLE_DIR/*.xcodeproj" >/dev/null 2>&1; then
  echo "==> Initializing Tauri iOS Xcode project (src-tauri/gen/apple)"
  bunx tauri ios init
fi

XCODEPROJ="$(find "$APPLE_DIR" -maxdepth 2 -name '*.xcodeproj' | head -n 1)"
if [[ -z "$XCODEPROJ" ]]; then
  echo "error: no .xcodeproj found under $APPLE_DIR" >&2
  exit 1
fi

echo "==> Building iOS bundle & IPA with xtool: $XCODEPROJ"
mkdir -p "$OUT_DIR"
# shellcheck disable=SC2086
xtool project build "$XCODEPROJ" \
  --configuration "$CONFIG" \
  --arch arm64 \
  --out "$OUT_DIR" \
  --ipa \
  $SIGN_FLAG \
  $INSTALL_FLAG

echo "==> Done. Artifacts in: $OUT_DIR"
ls -la "$OUT_DIR"
