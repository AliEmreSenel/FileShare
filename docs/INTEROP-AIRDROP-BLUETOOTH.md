# Interoperability with AirDrop and Bluetooth file transfer

Status, December 2026: FileShare itself has no AirDrop. On Linux it can be
done, and is, by a module outside this project (`MODULES.md`). Bluetooth is
built (crate `fileshare-bluetooth`, see [What's built](#whats-built)). macOS is out of scope for AirDrop (it has AirDrop).

## Summary

| | Linux | Windows | Android | iOS | Browser |
| --- | --- | --- | --- | --- | --- |
| **Send to AirDrop** | With a module: needs a Wi-Fi card that can inject frames, root once for setting up, and an AWDL implementation | Not possible (no frame injection; no Wi-Fi Aware API) | Only if AirDrop over Wi-Fi Aware gets documented; not for third-party apps today | Already there: the system share sheet | No |
| **Receive from AirDrop** | Same as sending | Not possible | Same as sending | System only: AirDropped files land in Files or Photos, and the share extension sends them on | No |
| **AirDrop over the internet** | Not possible: needs Apple accounts and Apple's servers | Not possible | Not possible | System only | No |
| **Bluetooth OPP send** | **Built** (BlueZ profile API + our own OBEX) | **Built** (RFCOMM + our own OBEX) | **Built**: hands files to the system's Bluetooth share | Not possible (no OBEX; Classic Bluetooth needs MFi) | No (Web Bluetooth has no RFCOMM) |
| **Bluetooth OPP receive** | **Built** | **Built**, may lose to Windows' own receiver | No (only the system receives; files go to its folder) | Not possible | No |
| **Bluetooth discovery** | **Built**: OPP devices, and FileShare devices over BLE | **Built**: same | **Built**: FileShare devices over BLE | **Built**: FileShare devices over BLE (in the app) | No |

Bluetooth: built as above (Object Push on Linux and Windows, the system's
share on Android, BLE discovery of FileShare devices everywhere but the
browser). AirDrop: not in FileShare. The only open path (AWDL on Linux) needs
the right Wi-Fi card and root for setting up, which is a module's business.
Revisit when Apple's DMA obligations produce documented file-transfer
interop (below).

## AirDrop

### How it works

AirDrop finds devices over Bluetooth LE and transfers over a direct Wi-Fi
link. The sender advertises a short hash of its account's phone numbers and
email addresses; in *Contacts Only* mode a receiver answers only when the
hash matches one of its contacts, in *Everyone* mode it always answers. The
two then talk TLS, exchanging their iCloud identity certificates, and the
receiver's user accepts the transfer ([Apple Platform Security][apple-sec]).
The direct Wi-Fi link has been AWDL, Apple's proprietary protocol; the
service is found by mDNS (`_airdrop._tcp`) over that link and the transfer
is HTTPS requests carrying a CPIO archive, as reverse-engineered by
OpenDrop ([OpenDrop][opendrop]). The hashed identifiers also leak contact
details to nearby attackers ([Heinrich et al., USENIX Security 2021][sec21]).

What a third party can't have: an Apple-signed identity. So it can only
take part in *Everyone* mode, where the receiver doesn't require a sender
it can validate. That is also all Google's implementation does ([9to5Google][9to5]).

### State of the art

* **Google Quick Share ↔ AirDrop** (Pixel 10 from November 2025, Pixel 9
  and 70+ Android devices since): both directions, only in the iPhone's
  *Everyone for 10 minutes* mode, built by Google in Rust and reviewed by
  NetSPI ([Android Authority][aa], [Privacy Guides][pg], [Chip Dispatch][cd]).
  It ships as a Google Play system component, not an API apps can use.
  Press reports disagree on the link layer: several say iOS 26 moved AirDrop
  onto Wi-Fi Aware under the EU's DMA, others that Google re-implemented
  AWDL. Neither Google nor Apple documented it.
* **OpenDrop + OWL** (Linux): OWL is an AWDL implementation in user space;
  OpenDrop the AirDrop protocol on top ([OWL][owl], [OpenDrop][opendrop]).
  Needs a Wi-Fi card with monitor mode and frame injection, root, and a
  channel AWDL uses (6, 44 or 149); the card leaves normal Wi-Fi meanwhile.
  Experimental, *Everyone* mode only, and many chipsets (Intel AX200/AX211
  among them) don't work ([omdrop-owl][omdrop]).
* **Apple under the DMA**: the Commission's specification obliges Apple to
  support Wi-Fi Aware 4.0 (iOS 26, shipped worldwide) and to let third
  parties build the kind of proximity file transfer AirDrop does, through
  Wi-Fi Aware, DeviceDiscoveryUI and AccessorySetupKit ([EC proceedings][ec],
  [EC factsheet][ecf]). That gives *apps* a standard link to *iPhones*,
  not a way into AirDrop itself. Developers report that pairing iOS 26
  with Android over Wi-Fi Aware is still unreliable ([Apple forums][wa]).

### Per platform

* **Linux.** Feasible on Wi-Fi cards whose driver injects frames: an AWDL
  implementation, BLE advertising in Apple's format (BlueZ allows it), mDNS
  on the AWDL link, and the HTTPS/CPIO protocol. OWL takes the card off the
  network, but it needn't be: a card can visit AWDL's channel for its short
  windows and keep its normal connection, at the cost of speed.
* **Windows.** Drivers don't expose monitor mode or frame injection, and
  there's no general Wi-Fi Aware API, so there's nothing to build AWDL on.
  Not feasible.
* **Android.** Apps can't do AWDL (no monitor mode). Android has had a
  public Wi-Fi Aware API since 8.0 and lets apps advertise arbitrary BLE
  manufacturer data, so *if* iOS AirDrop accepts peers over Wi-Fi Aware and
  the protocol on top were known, an app could follow Google. Today that
  means reverse-engineering what Google did, which would break whenever
  Apple changes it. Users of supported phones already have it in Quick
  Share. Not now.
* **iOS.** AirDrop is the system's own: FileShare's files reach it through
  the share sheet, and AirDropped files land in Files or Photos, from where
  the share extension sends them on. FileShare doesn't register document
  types, so iOS doesn't offer it as the place to open an AirDropped file;
  adding `CFBundleDocumentTypes` would, if wanted.
* **AirDrop over the internet** (iOS 17.1+): a transfer that *started*
  nearby continues over Wi-Fi or cellular through Apple's servers when the
  devices move apart ([TechCrunch][tc]). It depends on Apple accounts on
  both ends and Apple's infrastructure; no third party can join it.
  FileShare's own relays and mailbox already do the equivalent between
  FileShare devices.

### What would change the answer

1. Apple documenting AirDrop's protocol over Wi-Fi Aware (a likely DMA
   outcome). Then Android (Wi-Fi Aware API) and Linux/Windows machines with
   NAN-capable drivers become possible without AWDL.
2. Apple opening *Contacts Only* to third-party identities (Google has
   asked to); until then only *Everyone* mode is reachable.

## Bluetooth file transfer (OBEX Object Push)

The Object Push Profile (OPP) sends a file as an OBEX `PUT` over RFCOMM;
devices advertise it with SDP service class `0x1105`. It is what "Send via
Bluetooth" uses on Android, Windows, Linux desktops and feature phones.
Classic Bluetooth gives roughly 100–250 KB/s, with no resume and no
authentication beyond pairing, so it suits small files to devices that
have nothing better.

* **Linux.** BlueZ ships `obexd`, with OPP client and server over D-Bus
  ([BlueZ][bluez]). Sending: `org.bluez.obex.Client1.CreateSession`
  (target `opp`) then `ObjectPush1.SendFile`. Receiving: register an
  `org.bluez.obex.Agent1` whose `AuthorizePush` maps to a FileShare offer
  (the user accepts it as usual) and moves the file in. Discovery:
  `Adapter1.StartDiscovery`, keeping devices whose UUIDs include OPP.
  Feasible, moderate effort, needs only a D-Bus client crate (`zbus`).
  Note the `obexd` registration bug in some releases ([bluez#2315][bz]).
* **Windows.** WinRT finds OPP devices with
  `RfcommDeviceService.GetDeviceSelector(RfcommServiceId.ObexObjectPush)`
  and the app speaks OBEX itself over a `StreamSocket`
  ([Microsoft Learn][ms]); OBEX PUT is small enough to implement. Receiving
  means publishing our own OPP SDP record with `RfcommServiceProvider`,
  which competes with Windows' own receiver (`fsquirt`); uncertain.
* **Android.** There is no public OPP API; the system Bluetooth app owns
  the OPP server, guarded by a privileged permission. Sending is easy: hand
  the files to the system (`ACTION_SEND` to the Bluetooth share). Receiving
  stays with the system, which saves to its own folder; FileShare can't
  take part ([AOSP manifest][aosp]).
* **iOS.** No OBEX at all, and Classic Bluetooth data for apps requires
  MFi accessories ([Apple forums][mfi]). Not possible. BLE works between
  FileShare apps only.
* **Browser.** Web Bluetooth is BLE GATT only, no RFCOMM. Not possible.

### Bluetooth between FileShare devices

Separately from OPP, BLE advertising lets FileShare devices find each other
with Wi-Fi off or on different networks (iOS included, through Core
Bluetooth), handing over to Wi-Fi, the LAN or a relay for the transfer.
That is a new `Discovery` backend publishing a short signed hint, feasible
on every platform but the browser.

### What's built

Crate `fileshare-bluetooth`, part of `fileshared` and the apps (daemon
feature `bluetooth`, on by default). Finding FileShare devices is on by
default, receiving files from anything else is not; both follow their
switches in Settings while running.

**Object Push** (`opp.rs`, `obex.rs`). FileShare speaks OBEX itself (a
small codec: CONNECT, PUT, DISCONNECT, ABORT) over an RFCOMM link the
platform gives it, so `obexd` isn't needed and pushes go through the usual
offer flow.

* Sending: `fsh send FILE --to bluetooth://AA:BB:CC:DD:EE:FF`, or a device
  under *Bluetooth* in the app (paired devices that offer OPP, phones and
  computers; *Look for devices* also scans). Folders go file by file. Each
  file waits for the other side to accept; a refusal ends the transfer as
  declined, and a failed one can be retried.
* Receiving (`[bluetooth] receive = true`): the first object of a
  connection becomes an offer like any other, never auto-accepted; once
  accepted, the rest of that connection joins it. Unanswered offers are
  declined after 100 s, and end when the sender leaves. Files are staged next
  to their destination, synced, then renamed to a name that doesn't exist yet
  (`a (1).txt`); nothing is overwritten. An object that isn't as long as the
  sender said fails, and those without a length are capped at 4 GiB.
* Linux: BlueZ over D-Bus (`zbus`): `ProfileManager1.RegisterProfile` for
  the OPP client and server roles, `Device1.ConnectProfile` to connect, and
  the socket BlueZ hands to `Profile1.NewConnection`. If `obexd` already
  serves OPP, receiving reports it.
* Windows: WinRT `RfcommDeviceService` and `StreamSocket` to send;
  `RfcommServiceProvider` with our own SDP record to receive, which may
  lose to Windows' own receiver (`fsquirt`) when that is open.
* Android: no API for Object Push, so the app hands files to the system's
  Bluetooth sharing (`bluetooth://share`, `BluetoothShare.kt`), which asks
  for a device. Receiving stays with the system.

Transfers show up next to FileShare's own, with `bluetooth://ADDRESS` as
the fingerprint. They have no safety words, pause, speed limits or file
choice: Object Push has none of that.

**Finding FileShare devices over Bluetooth LE** (`ble.rs`,
`[discovery] bluetooth = true`). A `Discovery` backend: each device
advertises service `625bd8b3-5bcd-4551-8eae-e6c071fe214b` and serves its
signed peer record from one readable characteristic
(`625bd8b4-…`), re-signed with as many addresses as fit 512 bytes
(Bluetooth itself, relays, then hole-punched and direct ones). Devices scan
for the service, read each one found at most once a minute, check the
signature, and list it under *Nearby* for 150 s; the transfer itself goes
over Wi-Fi, the LAN or a relay as usual, and over Bluetooth (below). Anyone nearby can read the device's name and key, as
on the LAN; the switch in Settings turns it off. It never stops looking, and
starts again by itself after Bluetooth was off or restarted.

* Linux: BlueZ `GattManager1`, `LEAdvertisingManager1` and a filtered LE
  scan for 6 of every 30 s, or of every 5 minutes while a link over
  Bluetooth is open, which a scan slows to a third or cuts. Not an
  `AdvertisementMonitor1`: that scans without pause, and an adapter kept two
  of them going after the program that made them was gone. A device that
  reads our record is read back over the same connection: that is how a
  paired phone is found, whose services BlueZ lists as they were when it was
  paired.
* Windows: `GattServiceProvider` and `BluetoothLEAdvertisementWatcher`.
* iOS and macOS: Core Bluetooth (in the app only: a process without
  `NSBluetoothAlwaysUsageDescription` would be killed, so `fileshared` on
  macOS reports it can't; iOS only while the app is open).
* Android: `BleBridge.kt`. Both phones ask for the permission the first
  time.

**Links over Bluetooth LE** (`link.rs`). A transport like the others
(`ble`), on L2CAP channels: a device says where it takes them in the record
it serves (`ble://PEER/PSM`). With no network it is the only path; next to
others the engine opens it as well and gives it chunks as fast as it
delivers them, if that ends the transfer sooner (see *Multipath* in
`PROTOCOL.md`). So a transfer starts over whatever connects first, moves to
Wi-Fi or the internet when that turns up, and goes on over Bluetooth when it
drops. The engine's own handshake runs on top: no pairing. Links close 30 s
after the last transfer.

* Linux: L2CAP sockets from the kernel (`l2cap.rs`; BlueZ has no D-Bus API
  for them). iOS and macOS: `CBL2CAPChannel`, through the socket behind its
  streams. Android 10+: `BluetoothSocket`, pumped by `BleBridge.kt`.
* Windows: apps have no API for L2CAP channels, so it only finds devices.

**In the apps**: a built-in module (`module.rs`, see `MODULES.md`), `fsh
module list` and `fsh module use bluetooth look|receive|discover [on|off]`.

**Tested**: the OBEX codec, Object Push end to end over in-memory links
(accepting, declining, retrying, no overwrites, cleanup), record trimming
and verification, unit tests; registration of both roles and the LE
service on a real BlueZ adapter. Discovery between a Linux laptop and an
iPhone on different networks, in both directions, and files from the laptop
to the iPhone over Bluetooth alone and next to Wi-Fi. Object Push hasn't been
tried against another device yet; Windows, macOS and Android are checked by
compiling.

**Speed**, measured from a laptop (Realtek RTL8852) to an iPhone over
Bluetooth LE: 13-15 KB/s, or 3-8 KB/s while the kernel scans in the
background, which can also cut the link (it then opens again). The kernel
scans whenever a paired LE device that connects by itself, such as a
keyboard, is off or away; a program can't stop that. So a share of a few MB
is fine over Bluetooth alone, and next to a network it adds little.

[apple-sec]: https://support.apple.com/guide/security/sec2261183f4/web
[opendrop]: https://pypi.org/project/opendrop/
[owl]: https://github.com/seemoo-lab/owl
[omdrop]: https://github.com/t4t5/omdrop-owl
[sec21]: https://tuprints.ulb.tu-darmstadt.de/20599/1/sec21-heinrich.pdf
[9to5]: https://9to5google.com/2025/11/20/android-quick-share-airdrop-pixel-10/
[aa]: https://www.androidauthority.com/quick-share-works-with-airdrop-3618023/
[pg]: https://www.privacyguides.org/news/2026/02/24/google-expands-quick-shares-airdrop-support-to-pixel-9-series/
[cd]: https://chipdispatch.com/articles/quick-share-to-airdrop-list-passes-70-android-devices
[ec]: https://digital-markets-act.ec.europa.eu/businesses-portal/interoperability/apple-specification-proceedings-interoperability-connected-devices-and-request-based-process_en
[ecf]: https://digital-markets-act.ec.europa.eu/factsheet-how-dma-making-smartphones-better-interoperability-and-data-portability-case-studies-2026-05-11_en
[wa]: https://developer.apple.com/forums/thread/790195
[tc]: https://techcrunch.com/2023/10/26/ios-17-1-will-let-you-continue-airdrop-transfers-over-cellular-data/
[bluez]: https://bluez.github.io/
[bz]: https://github.com/bluez/bluez/issues/2315
[ms]: https://learn.microsoft.com/en-us/windows/uwp/devices-sensors/send-or-receive-files-with-rfcomm
[aosp]: https://android.googlesource.com/platform/packages/apps/Bluetooth/+/00febcc/AndroidManifest.xml
[mfi]: https://developer.apple.com/forums/thread/700912
