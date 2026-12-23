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
  accepted: boolean;
  bytes_done: number;
  destination: string | null;
  complete: boolean;
  /** Why this file could not be sent (deleted, changed or unreadable). */
  failed?: string | null;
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
  chunk_size: number;
  chunks: number;
  /** Per cell: share of its chunks verified, 0..255. */
  done: number[];
  /** Per cell: 1 in flight, 2 sent (not confirmed yet), 4 copied (dedup), 8 failed. */
  flags: number[];
  files: { index: number; offset: number; size: number }[];
  wire_bytes: number;
  raw_bytes: number;
  dedup_bytes: number;
}

export interface TransferSummary {
  id: string;
  role: Role;
  peer: string;
  peer_name: string | null;
  peer_fingerprint: string;
  peer_verified: boolean;
  sas: string;
  status: TransferStatus;
  paused_local: boolean;
  paused_remote: boolean;
  message: string | null;
  files: FileSummary[];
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
  handle: string | null;
  verified: boolean;
  auto_accept: boolean;
  dest_dir: string | null;
  preferred_identity?: string | null;
  /** Speed limits for this device. */
  limits?: RateLimits;
  addresses: string[];
  last_seen: number;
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

export type BlipLevel = 'off' | 'signaling' | 'full';

export interface AppConfig {
  node: {
    display_name: string | null;
    state_dir?: string | null;
    download_dir: string | null;
    chunk_size: number;
    max_inflight: number;
    keep_partial_on_cancel: boolean;
    max_sessions_per_peer: number;
    compress?: boolean;
    dedup?: boolean;
    chunking?: 'fixed' | 'cdc';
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
    blip: boolean;
  };
  discovery: {
    lan: boolean;
    rendezvous: boolean;
    rendezvous_servers: string[];
    mainline: boolean;
    kad: boolean;
    nostr: boolean;
    nostr_relays: string[];
    blip: boolean;
    blip_level: BlipLevel;
    /** Be found by and find FileShare devices over Bluetooth LE. */
    bluetooth?: boolean;
  };
  bluetooth?: {
    /** Take files sent with "Send via Bluetooth" (asks first). */
    receive: boolean;
  };
  /** Offline delivery through the servers' mailboxes. */
  mailbox?: {
    enabled: boolean;
    max_bytes: number;
  };
  relay?: {
    serve: 'off' | 'auto' | 'on';
  };
  gui?: {
    notify_offers: boolean;
    notify_completions: boolean;
  };
}

export interface BlipStatus {
  available: boolean;
  enabled: boolean;
  level: BlipLevel;
  logged_in: boolean;
  connected: boolean;
  user_id?: string;
  email?: string;
  device_id?: string;
  last_error?: string;
}

/** A Blip account, one entry per person. */
export interface BlipPerson {
  user_id: string;
  name: string;
  online: boolean;
  devices: string[];
  saved: boolean;
  blip_contact: boolean;
  /** Their devices that run FileShare: sends go with FileShare over Blip. */
  fileshare_peers?: string[];
  /** One of the user's own other devices, listed on its own. */
  own?: boolean;
  /** Where to send instead of `user_id` (an own device's Blip address). */
  send_to?: string;
}

/** `bluetooth.status`: what Bluetooth can do here and is doing. */
export interface BluetoothStatus {
  adapter: { name: string | null; address: string | null; powered: boolean } | null;
  /** Files can be sent to and taken from any device (Linux, Windows). */
  files: boolean;
  /** Files can be handed to the system's Bluetooth sharing (Android). */
  system_share: boolean;
  receiving: boolean;
  receive_problem: string | null;
  /** FileShare devices can be found over Bluetooth LE here. */
  discovery: boolean;
  discovering: boolean;
  discovery_problem: string | null;
}

/** A device files can be sent to over Bluetooth (`bluetooth.devices`). */
export interface BluetoothDevice {
  address: string;
  name: string | null;
  paired: boolean;
  /** 'phone', 'computer', ... */
  kind: string | null;
  /** It runs FileShare: sent to this peer, files go over Wi-Fi or the internet. */
  peer?: string | null;
}

/** An installed plugin and what it shows (`plugin.list`). */
export interface Plugin {
  id: string;
  name: string;
  version: string;
  description: string;
  homepage: string | null;
  view: {
    /** Why it can't be used now. */
    problem: string | null;
    note: string | null;
    people: PluginPerson[];
    actions: PluginAction[];
  };
}

export interface PluginPerson {
  /** The address to send to. */
  to: string;
  name: string;
  detail: string;
}

export interface PluginAction {
  id: string;
  title: string;
  detail: string;
  busy: boolean;
  /** A setting; `null` for a button. */
  on: boolean | null;
}

/** A fetched plugin, for the user to decide about (`plugin.fetch`). */
export interface PluginOffer extends Omit<Plugin, 'view'> {
  token: number;
  from: string;
  /** The version it would replace. */
  installed: string | null;
}

/** Anyone the user can send to, whatever network reaches them. */
export interface Person {
  key: string;
  /** 'bluetooth' without `bluetooth`: the system's Bluetooth sharing. */
  kind: 'device' | 'blip' | 'nearby' | 'bluetooth' | 'plugin';
  name: string;
  online: boolean;
  verified: boolean;
  peer?: PeerEntry;
  blip?: BlipPerson;
  record?: PeerRecord;
  bluetooth?: BluetoothDevice;
  plugin?: PluginPerson & { plugin: string };
}

export type BackendEvent =
  | { type: 'offer_received'; transfer: TransferSummary }
  | { type: 'transfer_updated'; transfer: TransferSummary }
  | { type: 'progress'; id: string; bytes_done: number; bytes_total: number }
  | { type: 'file_completed'; id: string; index: number; path: string }
  | { type: 'session_up'; peer: string; info: LinkInfo; suite: string }
  | { type: 'peer_updated'; peer: string }
  | { type: 'session_down'; peer: string; reason: string }
  | { type: 'warning'; id: string | null; peer: string | null; message: string }
  | { type: 'code_used'; nameplate: string; peer: string }
  | { type: 'code_burned'; nameplate: string };

/** The app's connection to `fileshared`: lost (reconnecting), back, or
 * gone for good (it stopped and could not be started again). */
export type ConnectionState = 'lost' | 'back' | 'unavailable';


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

export interface ExternalAccountInfo {
  id: string;
  email: string;
  user_id: string;
  device_id: string;
  logged_in: boolean;
  connected: boolean;
  needs_reauth?: boolean;
  is_default: boolean;
}

export interface ExternalAccountsResponse {
  default?: string | null;
  accounts: ExternalAccountInfo[];
  preferred_accounts?: Record<string, string>;
}


/** Files shared with the app by the OS; `to` is a contact chosen in the share sheet. */
export interface SharedBatch {
  paths: string[];
  to: string | null;
}
