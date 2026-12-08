#!/usr/bin/env python3
"""Add FileShare's Android pieces to the project `tauri android init` generates.

Usage: android-patch.py <src-tauri/gen/android>

- copies android/*.kt (MainActivity with the share sheet, ShareShortcuts,
  KeystoreBridge) over the generated sources,
- copies android/res/ (direct-share targets),
- adds the share intent filters and the shortcuts metadata to MainActivity in
  AndroidManifest.xml,
- asks for ACCESS_NETWORK_STATE, which NetworkBridge needs to tell whether
  the network is metered.

Running it twice leaves the project as after one run.
"""
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "android"
PACKAGE = "io/fileshare/desktop"
MARK = "<!-- fileshare: share sheet -->"
ADDITIONS = f"""
            {MARK}
            <intent-filter>
                <action android:name="android.intent.action.SEND" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:mimeType="*/*" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.SEND_MULTIPLE" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:mimeType="*/*" />
            </intent-filter>
            <meta-data
                android:name="android.app.shortcuts"
                android:resource="@xml/fileshare_shortcuts" />
"""


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    gen = Path(sys.argv[1])
    main_dir = gen / "app" / "src" / "main"
    if not (main_dir / "AndroidManifest.xml").is_file():
        print(f"no Android project at {gen}", file=sys.stderr)
        return 1

    java = main_dir / "java" / PACKAGE
    java.mkdir(parents=True, exist_ok=True)
    for kt in sorted(HERE.glob("*.kt")):
        shutil.copy2(kt, java / kt.name)
    shutil.copytree(HERE / "res", main_dir / "res", dirs_exist_ok=True)

    manifest = main_dir / "AndroidManifest.xml"
    text = manifest.read_text()
    if MARK not in text:
        m = re.search(r'<activity\b[^>]*android:name="[^"]*MainActivity"[^>]*>', text, re.S)
        if not m:
            print("MainActivity not found in AndroidManifest.xml", file=sys.stderr)
            return 1
        end = text.index("</activity>", m.end())
        text = text[:end] + ADDITIONS.lstrip("\n") + "        " + text[end:]
    if "android.permission.ACCESS_NETWORK_STATE" not in text:
        at = text.index("<application")
        text = text[:at] + '<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />\n    ' + text[at:]
    manifest.write_text(text)
    print(f"patched {gen}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
