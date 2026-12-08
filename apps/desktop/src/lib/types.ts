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
}

export interface PeerEntry {
  peer: string | null;
  name: string | null;
  handle: string | null;
  verified: boolean;
  auto_accept: boolean;
  dest_dir: string | null;
  preferred_identity?: string | null;
  addresses: string[];
  last_seen: number;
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
    mailbox?: boolean;
  };
  relay?: {
    serve: 'off' | 'auto' | 'on';
  };
  gui?: {
    notify_offers: boolean;
    notify_completions: boolean;
    mailbox_opt_in: boolean;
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
}

/** Anyone the user can send to, whatever network reaches them. */
export interface Person {
  key: string;
  kind: 'device' | 'blip' | 'nearby';
  name: string;
  online: boolean;
  verified: boolean;
  peer?: PeerEntry;
  blip?: BlipPerson;
  record?: PeerRecord;
}

export type BackendEvent =
  | { type: 'offer_received'; transfer: TransferSummary }
  | { type: 'transfer_updated'; transfer: TransferSummary }
  | { type: 'progress'; id: string; bytes_done: number; bytes_total: number }
  | { type: 'file_completed'; id: string; index: number; path: string }
  | { type: 'session_up'; peer: string; info: LinkInfo; suite: string }
  | { type: 'peer_updated'; peer: string }
  | { type: 'session_down'; peer: string; reason: string }
  | { type: 'warning'; id: string | null; peer: string | null; message: string };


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
