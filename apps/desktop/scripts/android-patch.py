#!/usr/bin/env python3
"""Add FileShare's Android pieces to the project `tauri android init` generates.

Usage: android-patch.py <src-tauri/gen/android>

- copies android/*.kt (MainActivity with the share sheet, ShareShortcuts,
  KeystoreBridge) over the generated sources,
- copies android/res/ (direct-share targets),
- keeps the app's data out of backups and off the next phone: it has this
  device's key, which only one device can have,
- adds the share intent filters and the shortcuts metadata to MainActivity in
  AndroidManifest.xml,
- asks for ACCESS_NETWORK_STATE, which NetworkBridge needs to tell whether
  the network is metered, and CHANGE_WIFI_MULTICAST_STATE for the multicast
  lock nearby discovery needs,
- declares TransferService, the foreground service that keeps transfers
  going off screen, with the permissions it needs,
- asks for the Bluetooth permissions BleBridge needs to find FileShare
  devices over Bluetooth LE (only used once turned on in Settings),
- declares the FileProvider BluetoothShare hands files to the system's
  Bluetooth sharing through, and that it looks for apps that take shares.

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

# (permission, extra attributes)
PERMISSIONS = [
    ("ACCESS_NETWORK_STATE", ""),
    ("CHANGE_WIFI_MULTICAST_STATE", ""),
    ("FOREGROUND_SERVICE", ""),
    ("FOREGROUND_SERVICE_DATA_SYNC", ""),
    ("POST_NOTIFICATIONS", ""),
    # Bluetooth LE discovery: "Nearby devices" on Android 12 and later...
    ("BLUETOOTH_SCAN", 'android:usesPermissionFlags="neverForLocation"'),
    ("BLUETOOTH_ADVERTISE", ""),
    ("BLUETOOTH_CONNECT", ""),
    # ...and before, Bluetooth plus location, which scanning needed then.
    ("BLUETOOTH", 'android:maxSdkVersion="30"'),
    ("BLUETOOTH_ADMIN", 'android:maxSdkVersion="30"'),
    ("ACCESS_FINE_LOCATION", 'android:maxSdkVersion="30"'),
]
OUTSIDE_MARK = "<!-- fileshare: bluetooth -->"
OUTSIDE = f"""{OUTSIDE_MARK}
    <uses-feature android:name="android.hardware.bluetooth_le" android:required="false" />
    <queries>
        <intent>
            <action android:name="android.intent.action.SEND" />
            <data android:mimeType="*/*" />
        </intent>
        <intent>
            <action android:name="android.intent.action.SEND_MULTIPLE" />
            <data android:mimeType="*/*" />
        </intent>
    </queries>
    """
PROVIDER_MARK = "<!-- fileshare: file provider -->"
PROVIDER = f"""    {PROVIDER_MARK}
        <provider
            android:name="androidx.core.content.FileProvider"
            android:authorities="${{applicationId}}.fileshare-files"
            android:exported="false"
            android:grantUriPermissions="true">
            <meta-data
                android:name="android.support.FILE_PROVIDER_PATHS"
                android:resource="@xml/fileshare_paths" />
        </provider>
"""
SERVICE_MARK = "<!-- fileshare: transfer service -->"
SERVICE = f"""    {SERVICE_MARK}
        <service
            android:name=".TransferService"
            android:exported="false"
            android:foregroundServiceType="dataSync" />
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
    for permission, extra in PERMISSIONS:
        # The closing quote: BLUETOOTH is a prefix of BLUETOOTH_SCAN.
        if f'android.permission.{permission}"' not in text:
            at = text.index("<application")
            attrs = f" {extra}" if extra else ""
            text = text[:at] + f'<uses-permission android:name="android.permission.{permission}"{attrs} />\n    ' + text[at:]
    if "android:allowBackup" not in text:
        no = 'android:allowBackup="false" android:dataExtractionRules="@xml/fileshare_no_backup"'
        text = text.replace("<application", f"<application {no}", 1)
    if OUTSIDE_MARK not in text:
        at = text.index("<application")
        text = text[:at] + OUTSIDE + text[at:]
    if SERVICE_MARK not in text:
        end = text.index("</application>")
        text = text[:end] + SERVICE + "    " + text[end:]
    if PROVIDER_MARK not in text:
        end = text.index("</application>")
        text = text[:end] + PROVIDER + "    " + text[end:]
    manifest.write_text(text)
    print(f"patched {gen}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
