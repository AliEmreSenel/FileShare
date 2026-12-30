# Building FileShare Desktop & Mobile (Tauri 2)

`apps/desktop` is the Tauri 2 GUI for FileShare supporting **Linux**, **macOS**, **Windows**, **Android**, and **iOS**.

## Architecture overview

- **Frontend** (`apps/desktop/src`): Svelte 5 + Vite + TypeScript.
- **Rust Tauri core** (`apps/desktop/src-tauri`):
  - **Desktop**: Connects to `fileshared` over local IPC (`fileshare_ipc::IpcBackend`), automatically spawning `fileshared` if it is not running yet, and falls back to an in-process `fileshare_ipc::EmbeddedBackend` if the daemon binary is unavailable.
  - **Mobile (iOS / Android)**: Runs `EmbeddedBackend` directly inside the app sandbox using app-local state and download directories.

## Prerequisites

- Rust stable toolchain (`rustc >= 1.98`) + Cargo
- [Bun](https://bun.sh/) (or Node 22+)
- Install frontend packages:
  ```sh
  cd apps/desktop
  bun install
  ```

---

## Linux

### System dependencies (webkit2gtk-4.1, GTK3, libsoup3)

- **Debian / Ubuntu**:
  ```sh
  sudo apt-get update
  sudo apt-get install -y \
    libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev \
    libayatana-appindicator3-dev librsvg2-dev patchelf
  ```
- **Arch Linux**:
  ```sh
  sudo pacman -S webkit2gtk-4.1 gtk3 libsoup3 libappindicator-gtk3 librsvg
  ```

### Build & run

```sh
cd apps/desktop
bun run build
cd ../..
cargo build -p fileshare-daemon -p fileshare-desktop
# Or build full Tauri bundle (.deb / .AppImage):
cd apps/desktop && bunx tauri build
```

---

## macOS (x86_64 & aarch64)

Requires Xcode Command Line Tools (`xcode-select --install`).

```sh
rustup target add x86_64-apple-darwin aarch64-apple-darwin
cd apps/desktop
bun install
bunx tauri build --target aarch64-apple-darwin
bunx tauri build --target x86_64-apple-darwin
```

---

## Windows

Requires Microsoft Visual Studio Build Tools (C++ workload) and WebView2 (pre-installed on Windows 10/11).

```powershell
cd apps\desktop
bun install
bunx tauri build
```

---

## Android

Requires JDK 17 and Android SDK + NDK (`ANDROID_HOME`, `NDK_HOME`).

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cd apps/desktop
bun install
bun run build
bunx tauri android init
python3 scripts/android-patch.py src-tauri/gen/android
bunx tauri android build --apk
```

`android-patch.py` puts what's in `apps/desktop/android` into the generated project: the share sheet, transfers in the background, Bluetooth, keys in the Android keystore, and the permissions they need. Without it the app builds, but has none of that.

---

## iOS (macOS host)

Requires Xcode on macOS.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cd apps/desktop
bun install
bun run build
bunx tauri ios init
bunx tauri ios build
```

This project has none of the Swift parts in `apps/desktop/ios` (share sheet, transfers in the background, answering offers from a notification). The app with all of it is built with `xtool`, as below.

---

## iOS on Linux via `xtool` (`xtool-rs`)

You can cross-compile, sign, and package the iOS app from Linux using [`xtool`](https://github.com/xtool-org/xtool) / `xtool-rs` (tested with `xtool` installed at `~/.cargo/bin/xtool`).

### Prerequisites on Linux

1. `aarch64-apple-ios` Rust target:
   ```sh
   rustup target add aarch64-apple-ios
   ```
2. A Linux Swift toolchain (`swift 6.4.x` with `clang` and `ld64.lld`) and a Darwin Swift SDK installed from your own Xcode archive:
   ```sh
   xtool setup
   xtool sdk install /path/to/Xcode.xip
   ```
3. For device signing/installation: an Apple account or App Store Connect API key (`xtool auth login`), `usbmuxd`, and a paired iOS device.

### Building and installing

Tauri's iOS project generator (`tauri ios init`) only runs on macOS, so on
Linux the app is built as the SwiftPM package in `apps/desktop/ios`:

```sh
# Frontend + Rust staticlib + Swift (Tauri and plugin code) + .app:
./apps/desktop/scripts/ios-xtool.sh

# The same, then sign and install on the USB-connected device:
./apps/desktop/scripts/ios-xtool.sh --install
xtool launch XTL-<TEAM>.io.fileshare.mobile     # bundle ID as `xtool apps` lists it

# Only cross-compile the Rust staticlib:
./apps/desktop/scripts/ios-linux.sh --rust-only
```

`ios-xtool.sh` builds the Rust library with `tauri/custom-protocol` (the UI
is embedded, no dev server), copies the Swift sources of the exact `tauri`,
`tauri-plugin-dialog` and `tauri-plugin-notification` versions in
`Cargo.lock` into `ios/Vendor/`, and links them with the library. The app
runs the whole daemon in-process (rendezvous server, relays, NAT traversal,
discovery) with its state in Application Support and received files in
Documents. Its logs go to the system log: `xtool logs | grep fileshare:`.

A free Apple account signs for 7 days; run `--install` again to renew.

---

## Running tests

```sh
# Frontend typecheck + Vitest unit tests
cd apps/desktop
bun run check
bun run test

# Rust workspace tests (includes MemNetwork command-layer tests in fileshare-desktop)
cargo test --workspace --locked

# Clippy lints
cargo clippy --workspace --all-targets --locked -- -D warnings
```

## Web app

The web app is the same interface on the same engine, which
`crates/fileshare-web` builds as WebAssembly (`wasm32-wasip1-threads`). What
the engine asks of an operating system, `apps/desktop/src/web` answers: its
threads are workers, its files are in the browser's private storage, and the
page opens its connections (WebSocket and WebRTC).

```sh
rustup target add wasm32-wasip1-threads   # once; needs clang and llvm too
cd apps/desktop
bun install                               # once
scripts/build-web.sh                      # into crates/fileshare-server/static/app
cargo build --release -p fileshare-server # which embeds it
```

A server built without that step works, and says at `/` that it has no web
app. The Dockerfile does both.

`node_modules/.bin/vite --mode web`, with a server on port 8080, serves the
web app for working on it. Without `--mode` it's the interface on a fake
backend, for working on layouts.
