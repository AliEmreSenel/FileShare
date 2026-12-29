export type Role = 'Sender' | 'Receiver';

/** How far a transfer is. While it isn't over it can still wait: see `waits`. */
export type TransferStatus =
  /** Sending: they haven't answered yet. */
  | { state: 'offered' }
  | { state: 'awaiting_decision' }
  | { state: 'active' }
  /** All of it is there, but for what couldn't be sent. */
  | { state: 'completed' }
  | { state: 'rejected'; reason: string }
  /** With a reason it couldn't go on; without one someone just ended it. */
  | { state: 'cancelled'; by_local: boolean; reason: string };

/** Why a transfer doesn't go on right now. */
export interface Wait {
  /** It's about this device, and not the other one. */
  mine: boolean;
  /** Someone paused it, or: it's for a network that isn't metered, the folder
   * can't be used, there's no room, only files that can't be had are missing
   * (or were changed since they were sent), or a module is. All but a pause end by themselves once that's over. */
  reason: 'paused' | 'metered' | 'place' | 'full' | 'files' | 'changed' | 'module';
  text: string;
}

/** Files by their place in the list, or bytes: each range goes up to before its
 * second number. */
export type Ranges = [number, number][];

export interface LinkInfo {
  transport: string;
  remote: string;
  relayed: boolean;
  /** This device's network interface, if known. */
  via?: string;
}

export interface FileSummary {
  index: number;
  path: string;
  size: number;
  /** When it was changed last, in seconds, as the sender says. */
  mtime?: number;
  bytes_done: number;
  destination: string | null;
  complete: boolean;
  /** Why this file doesn't come, if it doesn't. */
  failed?: string;
  /** Why it can't be had right now, if it can't. */
  waits?: string;
  priority: FilePriority;
}

/** What's in a folder of a transfer: a file, or another folder. */
export interface Item {
  name: string;
  /** The first of its files, and how many there are. */
  from: number;
  files: number;
  size: number;
  bytes_done: number;
  /** How many of them can't be had: right now, or at all. */
  missing?: number;
  /** Null if they differ in that. */
  priority: FilePriority | null;
  /** If it's a file. */
  file?: FileSummary;
}

/** How many files are wanted, are there by now, and don't come. */
export interface FileCounts {
  files: number;
  done: number;
  without: number;
}

export type FilePriority = 'skip' | 'low' | 'normal' | 'high';

/** Bytes per second each way; null/absent means no limit. */
export interface RateLimits {
  upload?: number | null;
  download?: number | null;
}

/**
 * The whole transfer as one bar (torrent-style): the files that are wanted end
 * to end at their real size, in up to 512 cells.
 */
export interface TransferMap {
  total_bytes: number;
  /** Per cell: how much of it is there, 0..255. */
  done: number[];
  /** Per cell: 1 on its way, 2 sent (not confirmed yet), 4 was here already, 8 can't be had. */
  flags: number[];
  /** Nothing if there are more than cells. */
  files: { index: number; offset: number; size: number }[];
  wire_bytes: number;
  raw_bytes: number;
  dedup_bytes: number;
  /** Of what others are sent as well: bytes that came from them, and went to them. */
  from_others: number;
  to_others: number;
}

/** About a transfer that several are sent at once. */
export interface Shared {
  /** The same for all that were sent together. */
  id: string;
  /** Receiving: how many others can pass on what they have, and how many do now. */
  others: number;
  here: number;
}

export interface TransferSummary {
  /** When it was so: what's greater is later. */
  as_of: number;
  id: string;
  role: Role;
  peer: string;
  peer_name: string | null;
  peer_fingerprint: string;
  peer_verified: boolean;
  /** They aren't one of the user's contacts. */
  stranger?: boolean;
  sas: string;
  status: TransferStatus;
  /** Why it doesn't go on right now, if it doesn't: what's about this device
   * first. */
  waits?: Wait[];
  message: string | null;
  /** The first of its files. `api.browse` has all. */
  files: FileSummary[];
  counts: FileCounts;
  bytes_total: number;
  bytes_done: number;
  dest_dir: string | null;
  paths: LinkInfo[];
  created_at: number;
  /** Allowed to use a metered network anyway. */
  allow_metered?: boolean;
  /** This transfer's own speed limit, bytes per second. */
  rate_limit?: number | null;
  /** Sending: how many files were found so far, with `bytes_total`. They hear of
   * it once that's all. */
  listing?: FileCounts;
  /** Sending: the other device hasn't said yet that its user is asked. It may
   * be off. */
  unheard?: boolean;
  /** Why the other device can't be reached, if someone on the way says so. */
  refused?: string;
  /** Theirs is too different: it waits until one of the two is updated. */
  version?: Version;
  shared?: Shared | null;
}

/** Bytes moved in one second. */
export interface ActivitySample {
  net_in: number;
  net_out: number;
  disk_read: number;
  disk_write: number;
}

export interface ActivitySnapshot {
  /** One entry per second, oldest first. */
  per_second: ActivitySample[];
  /** Everything since the app started. */
  totals: ActivitySample;
  uptime_secs: number;
}

export interface PeerEntry {
  peer: string | null;
  name: string | null;
  /** The user picked the name. */
  nickname?: boolean;
  handle: string | null;
  verified: boolean;
  auto_accept: boolean;
  dest_dir: string | null;
  /** Speed limits for this device. */
  limits?: RateLimits;
  addresses: string[];
  last_seen: number;
  /** Or it only connected, and the user has had nothing to do with it. */
  added?: boolean;
  /** Blocked: it can't connect or send. */
  blocked?: boolean;
}

export interface PeerRecord {
  peer: string;
  seq: number;
  expires_at: number;
  name: string | null;
  handle: string | null;
  addresses: string[];
}

/** Their version of FileShare, next to this one. */
export type Version = 'older' | 'newer';

export interface GuiStatus {
  /** Devices it's connected to. */
  connected: string[];
  /** Those whose version is too different to send each other files. */
  versions?: Record<string, Version>;
  peer_id: string;
  fingerprint: string;
  name: string | null;
  listen: string[];
  discovery: string[];
  version: string;
  /** The network is metered (mobile data), as far as the app can tell. */
  metered?: boolean;
  pause_on_metered?: boolean;
  limits?: RateLimits;
  /** Those for finding devices. Missing if none are used. */
  servers?: { set: number; connected: number } | null;
  /** Settings were changed that only count once FileShare was started again. */
  restart?: boolean;
  mode: 'daemon' | 'embedded';
  download_dir: string;
  state_dir: string;
}

export interface CodeWithQr {
  code: string;
  qr_uri: string;
  qr_svg: string;
}

export interface QrPayload {
  uri: string;
  svg: string;
}

export interface AppConfig {
  node: {
    display_name: string | null;
    state_dir?: string | null;
    download_dir: string | null;
    max_inflight: number;
    max_sessions_per_peer: number;
    compress?: boolean;
    dedup?: boolean;
    /** App-wide speed limits, bytes per second (null = none). */
    upload_limit?: number | null;
    download_limit?: number | null;
    /** Hold transfers on metered networks (mobile data). */
    pause_on_metered?: boolean;
    /** Whether the network counts as metered. */
    metered?: 'auto' | 'always' | 'never';
  };
  transports: {
    tcp: boolean;
    tcp_bind: string;
    quic: boolean;
    quic_bind: string;
    relay: boolean;
    webrtc: boolean;
    stun_servers: string[];
  };
  discovery: {
    /** People nearby who aren't contacts see this device. */
    discoverable: boolean;
    lan: boolean;
    rendezvous: boolean;
    rendezvous_servers: string[];
    mainline: boolean;
    kad: boolean;
    nostr: boolean;
    nostr_relays: string[];
  };
  relay?: {
    serve: 'off' | 'auto' | 'on';
    policy: { access?: 'pass' | 'open' | 'allowlist'; [key: string]: unknown };
  };
  gui?: {
    notify_offers: boolean;
    notify_completions: boolean;
  };
}

/** Someone, or one way to them, that nothing is taken from (`people.blocked`). */
export interface Blocked {
  to: string;
  name: string | null;
}

/** One of the modules FileShare is made of, or an added one, and what it shows
 * (`module.list`, docs/MODULES.md). */
export interface Module {
  id: string;
  type: 'transfer' | 'transport' | 'discovery' | 'change' | 'service';
  name: string;
  version: string;
  description: string;
  homepage?: string | null;
  /** The version of the interface for modules that it needs, like `1.0`. */
  interface: string;
  capabilities: ('send' | 'receive' | 'pause' | 'connect' | 'discover' | 'prepare' | 'finish' | 'pack' | 'keep' | 'methods')[];
  /** What it's allowed. */
  needs: string[];
  /** The modules it works with. */
  uses: { id: string; optional: boolean }[];
  /** Part of FileShare: it can't be removed. */
  built_in: boolean;
  on: boolean;
  /** What switches it on and off, if anything does. */
  setting?: string | null;
  /** It may do whatever a module can. This and what follows is the user's
   * choice, and not there for FileShare's own parts. */
  trusted?: boolean;
  /** Which it may use. */
  folders?: string[];
  /** One that changes files does so with all of them, not only when picked. */
  always?: boolean;
  /** Where it came from, if that's on the internet. */
  from?: string | null;
  /** Install newer versions that want no more. */
  update?: boolean;
  /** A version that isn't installed by itself. */
  newer?: string | null;
  helper: ModuleHelper | null;
  view: {
    /** Why it can't be used now. */
    problem: string | null;
    note: string | null;
    people: ModulePerson[];
    actions: ModuleAction[];
  };
}

/** The part of a module that runs outside FileShare, as administrator. */
export interface ModuleHelper {
  /** What it does and changes on the computer. */
  says: string;
  /** What sets it up. */
  script: string;
  installed: boolean;
  /** It's being set up or removed: that waits for the user's password. */
  busy: boolean;
  /** How that went, if there's something to say. */
  note: string | null;
}

export interface ModulePerson {
  /** The address to send to. */
  to: string;
  name: string;
  detail: string;
  online: boolean;
  /** Listed with FileShare's own contacts. */
  contact: boolean;
  /** Their devices that run FileShare, which aren't listed again. */
  peers: string[];
  actions: ModuleAction[];
}

/** A switch (`on`), a line to type (`input`) or a button. */
export interface ModuleAction {
  id: string;
  title: string;
  detail: string;
  busy: boolean;
  /** Shown in the settings. */
  settings: boolean;
  on: boolean | null;
  input: { hint: string; kind: 'text' | 'email' | 'code' } | null;
}

/** A fetched module, for the user to decide about (`module.fetch`). */
export interface ModuleOffer extends ModuleOffered {
  token: number;
  /** Others it needs, which come with it. */
  with: ModuleOffered[];
}

export interface ModuleOffered extends Pick<Module, 'id' | 'name' | 'version' | 'description'> {
  from: string;
  service?: { says: string } | null;
  /** The version it would replace. */
  installed: string | null;
  /** What it wants to do that the installed version may not. */
  asks: string[];
}

/** What the names in a `Module` mean (`module.interface`). */
export type ModuleWords = Record<'types' | 'capabilities' | 'needs', { name: string; says: string }[]>;

/** Someone who can be sent to, as the service has them (`people.list`). */
export interface Known {
  name?: string;
  /** The same without what tells them from others who are called that, if there
   * are any. */
  plain?: string;
  /** Their files are taken without asking, from the ways that are `sure`. */
  accepts: boolean;
  /** All that lead to them: the first is the one to use. */
  ways: { to: string; name?: string; sure: boolean }[];
}

/** Several people who can be sent to at once (`groups.list`). */
export interface Group {
  /** `group://...` */
  to: string;
  name: string;
  /** Who made it, and says who's in it. Absent if that's the user. */
  owner?: GroupPerson;
  /** The user was asked to be in it, and hasn't answered. */
  asks: boolean;
  /** Everyone else. */
  people: GroupPerson[];
}

export interface GroupPerson {
  /** Let in since the user joined, or was last told who's in it. */
  new?: boolean;
  to: string;
  name?: string;
  /** They pass on what's sent to the group, or don't want to. Absent: they
   * haven't said. */
  shares?: boolean;
  /** They did, and don't want to any more. */
  left?: boolean;
  /** Their device doesn't know of the group yet. */
  unheard?: boolean;
}

/** Anyone the user can send to, whatever network reaches them: also all of a
 * group. */
export interface Person {
  key: string;
  /** What sending to them takes: a device's id, or the address of a module's
   * contact or of a group. */
  way: string;
  kind: 'device' | 'nearby' | 'module' | 'group';
  name: string;
  /** See `Known`. */
  plain?: string;
  online: boolean;
  verified: boolean;
  peer?: PeerEntry;
  version?: Version;
  record?: PeerRecord;
  module?: ModulePerson & { of: Module };
  group?: Group;
  /** Their files are taken without asking, where it's `sure` that it's them. */
  accepts?: boolean;
  sure?: boolean;
  /** Set if there are several ways to reach them. The rest is about the first,
   * which is used unless the user says otherwise. */
  ways?: Person[];
}

export type BackendEvent =
  | { type: 'offer_received'; transfer: TransferSummary }
  | { type: 'transfer_updated'; transfer: TransferSummary }
  | { type: 'transfer_removed'; id: string; as_of: number }
  /** Some events were lost: ask for everything again. */
  | { type: 'missed' }
  | { type: 'groups_changed' }
  | { type: 'progress'; id: string; bytes_done: number; bytes_total: number }
  | { type: 'file_completed'; id: string; index: number; path: string }
  | { type: 'session_up'; peer: string; info: LinkInfo; suite: string }
  | { type: 'peer_updated'; peer: string }
  | { type: 'session_down'; peer: string; reason: string }
  | { type: 'warning'; id: string | null; peer: string | null; message: string }
  | { type: 'code_used'; nameplate: string; peer: string }
  | { type: 'code_burned'; nameplate: string };

/** The app's connection to `fileshared`: lost (reconnecting), back, or
 * gone for good (it stopped and could not be started again). A browser has it
 * in one tab at a time: maybe elsewhere, and maybe that one is asleep and can't
 * let go of it. Where it stopped, or can't run, it says why. */
export type ConnectionState = 'lost' | 'back' | 'unavailable' | 'elsewhere' | 'asleep' | { stopped: string };


export interface SpeedSample {
  lastBytes: number;
  lastAtMs: number;
  bytesPerSec: number;
}

export interface ToastItem {
  id: number;
  tone: 'info' | 'success' | 'error';
  message: string;
}

export interface RelayInfo {
  url: string;
  peer_id?: string | null;
  connected: boolean;
  configured: boolean;
  source: string;
  access: string;
  ewma_rtt_ms?: number | null;
  consecutive_failures: number;
  quarantined: boolean;
  priority: number;
}

export interface RelayListResponse {
  relays: RelayInfo[];
}

export interface RelayPassInfo {
  index: number;
  id: string;
  version: number;
  issuer: string;
  issuer_fingerprint: string;
  subject?: string | null;
  common: boolean;
  relay?: string | null;
  not_after: number;
  expired: boolean;
  label?: string | null;
}

export interface RelayStatusResponse {
  device: string;
  passes: RelayPassInfo[];
  servers: unknown[];
  serving?: {
    mode: string;
    relay_id: string;
    listening?: string | null;
    public_url?: string | null;
    share?: string | null;
    reachable?: boolean | null;
    advertised: boolean;
    error?: string | null;
    using: string[];
  } | null;
}

/** Files shared with the app by the OS; `to` is a contact chosen in the share sheet. */
export interface SharedBatch {
  paths: string[];
  to: string | null;
  /** How many more there were that couldn't be read. */
  failed?: number;
}
