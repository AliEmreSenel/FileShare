export type Role = 'Sender' | 'Receiver';

export type TransferStatus =
  | 'Offered'
  | 'AwaitingDecision'
  | 'Active'
  | 'Completed'
  | { Rejected: { reason: string } }
  | { Cancelled: { by_local: boolean; reason: string } }
  | { Failed: { reason: string } };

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
  root: string;
  mime: string | null;
  /** When it was changed last, in seconds, as the sender says. */
  mtime?: number;
  accepted: boolean;
  bytes_done: number;
  destination: string | null;
  complete: boolean;
  /** Why this file could not be sent (deleted, changed or unreadable). */
  failed?: string | null;
  /** Why it's tried again once all others are there, if it is. */
  waits?: string | null;
  /** Receiver: download priority (torrent-style). */
  priority?: FilePriority;
}

export type FilePriority = 'skip' | 'low' | 'normal' | 'high';

/** Bytes per second each way; null/absent means no limit. */
export interface RateLimits {
  upload?: number | null;
  download?: number | null;
}

/**
 * The whole transfer as one bar (torrent-style): accepted files end to end
 * at their real size, in up to 512 cells.
 */
export interface TransferMap {
  total_bytes: number;
  chunks: number;
  /** Per cell: share of its chunks verified, 0..255. */
  done: number[];
  /** Per cell: 1 in flight, 2 sent (not confirmed yet), 4 copied (dedup), 8 failed. */
  flags: number[];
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
  paused_local: boolean;
  paused_remote: boolean;
  message: string | null;
  files: FileSummary[];
  /** Set if `files` are only the first of them, as in events and lists: how
   * many there are, are there by now, and couldn't be sent. */
  short?: { files: number; done: number; failed: number } | null;
  /** Set if `files` are only those it's at, of one with too many for a list. */
  parts?: PartsSummary | null;
  bytes_total: number;
  bytes_done: number;
  dest_dir: string | null;
  paths: LinkInfo[];
  created_at: number;
  /** Why this side paused itself (disk full ...), until resumed. */
  paused_reason?: string | null;
  /** Held until the network is no longer metered (mobile data). */
  waiting_for_unmetered?: boolean;
  /** Allowed to use a metered network anyway. */
  allow_metered?: boolean;
  /** This transfer's own speed limit, bytes per second. */
  rate_limit?: number | null;
  /** Data from before a restart is being checked. */
  checking?: boolean;
  /** Why the other device paused, when it said so. */
  remote_pause?: RemotePause | null;
  /** How far the check of data from before a restart has got. */
  checking_progress?: Hashing | null;
  /** Sending: the files are being read and hashed before the offer goes out. */
  preparing?: Hashing | null;
  /** Sending: the other device hasn't said yet that its user is asked. It may
   * be off. */
  unheard?: boolean;
  shared?: Shared | null;
}

/** A transfer with too many files for a single list, as a whole. */
export interface PartsSummary {
  files: number;
  /** Of these, how many are there. */
  done: number;
  failed: number;
  /** Files that were gone when it was their turn. */
  gone: number;
  /** Files that failed earlier and why, as far as there's room. */
  which: [string, string][];
}

/** Progress of reading and hashing files. */
export interface Hashing {
  bytes_done: number;
  bytes_total: number;
  files_done: number;
  files_total: number;
  current: string | null;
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

/** Why the other device holds a transfer. */
export type RemotePause = 'user' | 'metered' | 'cant_save' | 'failed';

export interface PeerEntry {
  peer: string | null;
  name: string | null;
  /** The user picked the name. */
  nickname?: boolean;
  handle: string | null;
  verified: boolean;
  auto_accept: boolean;
  dest_dir: string | null;
  preferred_identity?: string | null;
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

export interface GuiStatus {
  /** Devices it's connected to. */
  connected: string[];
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
    keep_partial_on_cancel: boolean;
    max_sessions_per_peer: number;
    compress?: boolean;
    dedup?: boolean;
    /** App-wide speed limits, bytes per second (null = none). */
    upload_limit?: number | null;
    download_limit?: number | null;
    /** Hold transfers on metered networks (mobile data). */
    pause_on_metered?: boolean;
    accept_from_contacts?: boolean;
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
  };
  discovery: {
    lan: boolean;
    rendezvous: boolean;
    rendezvous_servers: string[];
    mainline: boolean;
    kad: boolean;
    nostr: boolean;
    nostr_relays: string[];
  };
  /** Offline delivery through the servers' mailboxes. */
  mailbox?: {
    enabled: boolean;
    max_bytes: number;
    ttl_secs: number;
  };
  relay?: {
    serve: 'off' | 'auto' | 'on';
  };
  gui?: {
    notify_offers: boolean;
    notify_completions: boolean;
  };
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
  capabilities: ('send' | 'receive' | 'pause' | 'retry' | 'connect' | 'discover' | 'prepare' | 'finish' | 'pack' | 'keep' | 'methods')[];
  /** What it's allowed. */
  needs: string[];
  /** The modules it works with. */
  uses: { id: string; optional: boolean }[];
  /** Part of FileShare: it can't be removed. */
  built_in: boolean;
  on: boolean;
  /** It may do whatever a module can. This and what follows is the user's
   * choice, and not there for FileShare's own parts. */
  trusted?: boolean;
  /** Which it may use. */
  folders?: string[];
  /** One that changes files does so with all of them, not only when picked. */
  always?: boolean;
  /** Where it came from, if that's on the internet. */
  from?: string | null;
  /** A version that wants more than this one. */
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
  | { type: 'hashing'; id: string; hashing: Hashing }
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
  starred: boolean;
  source: string;
  access: string;
  groups: string[];
  ewma_rtt_ms?: number | null;
  consecutive_failures: number;
  quarantined: boolean;
  priority: number;
}

export interface RelayListResponse {
  relays: RelayInfo[];
  groups: string[];
  starred: string[];
}

export interface RelayPassInfo {
  index: number;
  id: string;
  version: number;
  issuer: string;
  issuer_fingerprint: string;
  subject?: string | null;
  common: boolean;
  group?: string | null;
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

export interface IdentityInfo {
  slug: string;
  label: string;
  peer_id: string;
  fingerprint: string;
  is_default: boolean;
  created_at: number;
}

export interface IdentitiesListResponse {
  default: string;
  identities: IdentityInfo[];
}

/** Files shared with the app by the OS; `to` is a contact chosen in the share sheet. */
export interface SharedBatch {
  paths: string[];
  to: string | null;
  /** How many more there were that couldn't be read. */
  failed?: number;
}
