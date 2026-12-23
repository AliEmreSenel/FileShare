import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import { open } from '@tauri-apps/plugin-dialog';
import { webApi, webDragDrop, webListen, webPickFiles } from './web';
import type {
  ActivitySnapshot,
  AppConfig,
  BackendEvent,
  BlipLevel,
  BlipPerson,
  BlipStatus,
  BluetoothDevice,
  BluetoothStatus,
  Plugin,
  PluginOffer,
  CodeWithQr,
  ConnectionState,
  ExternalAccountsResponse,
  GuiStatus,
  IdentitiesListResponse,
  FilePriority,
  IdentityInfo,
  PeerEntry,
  RateLimits,
  PeerRecord,
  QrPayload,
  RelayInfo,
  RelayListResponse,
  RelayPassInfo,
  RelayStatusResponse,
  SharedBatch,
  TransferMap,
  TransferSummary,
} from './types';

const callExt = <T = unknown>(method: string, params: Record<string, unknown> = {}) =>
  invoke<T>('call_ext', { method, params });

const tauriApi = {
  getStatus: () => invoke<GuiStatus>('get_status'),
  listTransfers: () => invoke<TransferSummary[]>('list_transfers'),
  getTransfer: (id: string) => invoke<TransferSummary>('get_transfer', { id }),
  transferMap: (id: string) => invoke<TransferMap>('transfer_map', { id }),
  sendFiles: (to: string, paths: string[], message?: string | null, fromIdentity?: string | null) =>
    invoke<string>('send_files', {
      to,
      paths,
      message: message ?? null,
      fromIdentity: fromIdentity ?? null,
    }),
  acceptTransfer: (id: string, files: number[] | null, destDir: string | null) =>
    invoke<void>('accept_transfer', { id, files, destDir }),
  rejectTransfer: (id: string, reason?: string | null) =>
    invoke<void>('reject_transfer', { id, reason: reason ?? null }),
  pauseTransfer: (id: string) => invoke<void>('pause_transfer', { id }),
  resumeTransfer: (id: string) => invoke<void>('resume_transfer', { id }),
  retryTransfer: (id: string) => invoke<void>('retry_transfer', { id }),
  /** This transfer's own speed limit in bytes/s; null lifts it. */
  setTransferLimit: (id: string, limit: number | null) => invoke<void>('set_transfer_limit', { id, limit }),
  setFilePriority: (id: string, files: number[], priority: FilePriority) =>
    invoke<void>('set_file_priority', { id, files, priority }),
  /** Let a transfer use mobile data / a metered network. */
  allowMetered: (id: string, allow: boolean) => invoke<void>('allow_metered', { id, allow }),
  getActivity: (seconds: number) => invoke<ActivitySnapshot>('get_activity', { seconds }),
  cancelTransfer: (id: string, reason?: string | null) =>
    invoke<void>('cancel_transfer', { id, reason: reason ?? null }),
  removeTransfer: (id: string) => invoke<void>('remove_transfer', { id }),
  listPeers: () => invoke<PeerEntry[]>('list_peers'),
  listNearbyPeers: () => invoke<PeerRecord[]>('list_nearby_peers'),
  updatePeer: (input: {
    peer: string;
    name?: string | null;
    verified?: boolean | null;
    auto_accept?: boolean | null;
    dest_dir?: string | null;
    preferred_identity?: string | null;
    limits?: RateLimits | null;
  }) => invoke<void>('update_peer', { input }),
  addPeer: (peer: string, addresses: string[], name?: string | null) =>
    invoke<void>('add_peer', { peer, addresses, name: name ?? null }),
  removePeer: (peer: string) => invoke<void>('remove_peer', { peer }),
  blockPeer: (peer: string, blocked: boolean) => invoke<void>('block_peer', { peer, blocked }),
  /** Withdraw a pairing code nobody used. */
  revokeCode: (code: string) => invoke<void>('revoke_code', { code }),
  /** Open a received file with its usual app. */
  openPath: (path: string) => invoke<void>('open_path', { path }),
  /** Show a received file in the file manager. */
  revealPath: (path: string) => invoke<void>('reveal_path', { path }),
  restartApp: () => invoke<void>('restart_app'),
  peerSas: (peer: string) => invoke<string>('peer_sas', { peer }),
  createCode: (ttlSecs?: number | null) =>
    invoke<CodeWithQr>('create_code', { ttlSecs: ttlSecs ?? null }),
  pairCode: (code: string) => invoke<string>('pair_code', { code }),
  myQr: () => invoke<QrPayload>('my_qr'),
  importQr: (uri: string) => invoke<string>('import_qr', { uri }),
  getConfig: () => invoke<AppConfig>('get_config'),
  setConfig: (key: string, value: unknown) =>
    invoke<AppConfig>('set_config', { key, value }),
  previewOfferPaths: (destDir: string, relPaths: string[]) =>
    invoke<string[]>('preview_offer_paths', { destDir, relPaths }),
  takePendingDeepLinks: () => invoke<string[]>('take_pending_deep_links'),
  takePendingSharedPaths: () => invoke<string[]>('take_pending_shared_paths'),
  takePendingShare: () => invoke<SharedBatch[]>('take_pending_share'),
  blipStatus: () => invoke<BlipStatus>('blip_status'),
  blipRequestCode: (email: string) => invoke<void>('blip_request_code', { email }),
  blipLogin: (code: string) => invoke<BlipStatus>('blip_login', { code }),
  blipLogout: () => invoke<void>('blip_logout'),
  blipSetLevel: (level: BlipLevel) => invoke<BlipStatus>('blip_set_level', { level }),
  blipPeople: () => invoke<BlipPerson[]>('blip_people'),
  blipSearch: (query: string) => invoke<BlipPerson[]>('blip_search', { query }),
  blipSaveContact: (userId: string, name: string) =>
    invoke<void>('blip_save_contact', { userId, name }),
  blipForgetContact: (userId: string) => invoke<void>('blip_forget_contact', { userId }),
  blipSend: (userId: string, paths: string[]) =>
    invoke<string>('blip_send', { userId, paths }),
  callExt,
  bluetoothStatus: () => callExt<BluetoothStatus>('bluetooth.status'),
  /** Paired devices that take files; `scan` also looks for others (8 s). */
  bluetoothDevices: (scan = false) => callExt<BluetoothDevice[]>('bluetooth.devices', { scan }),
  /** Hand files to the system's Bluetooth sharing (Android). */
  bluetoothShare: (paths: string[]) => callExt<null>('bluetooth.share', { paths }),
  pluginList: () => callExt<Plugin[]>('plugin.list'),
  /** Get a plugin to look at; `pluginInstall` with its token installs it. */
  pluginFetch: (from: string) => callExt<PluginOffer>('plugin.fetch', { from }),
  pluginInstall: (token: number) => callExt<null>('plugin.install', { token }),
  pluginRemove: (id: string) => callExt<null>('plugin.remove', { id }),
  pluginAct: (id: string, action: string, on: boolean | null = null) =>
    callExt<null>('plugin.act', { id, action, on }),
  relayList: () => callExt<RelayListResponse>('relay.list'),
  relayDiscover: () => callExt<{ discovered: RelayInfo[] }>('relay.discover'),
  relayStar: (url: string, starred: boolean) =>
    callExt<{ url: string; starred: boolean }>('relay.star', { url, starred }),
  relaySetGroups: (groups: string[]) =>
    callExt<{ groups: string[] }>('relay.groups.set', { groups }),
  relayAdd: (spec: string) => callExt<{ spec: string; url: string }>('relay.add', { spec }),
  relayRemove: (url: string) => callExt<{ removed: boolean }>('relay.remove', { url }),
  relayStatus: () => callExt<RelayStatusResponse>('relay.status'),
  relayPassIssue: (params: {
    subject?: string | null;
    common?: boolean;
    group?: string | null;
    days?: number;
    label?: string | null;
  }) => callExt<{ pass: string; info: RelayPassInfo }>('relay.pass.issue', params),
  relayPassAdd: (pass: string) => callExt<RelayPassInfo>('relay.pass.add', { pass }),
  relayPassRemove: (index: number) => callExt<RelayPassInfo>('relay.pass.remove', { index }),
  identitiesList: () => callExt<IdentitiesListResponse>('identities.list'),
  identitiesCreate: (label: string, slug?: string | null) =>
    callExt<IdentityInfo>('identities.create', { label, slug: slug ?? null }),
  identitiesRename: (slug: string, label: string) =>
    callExt<IdentityInfo>('identities.rename', { slug, label }),
  identitiesDelete: (slug: string) => callExt<{ deleted: string }>('identities.delete', { slug }),
  identitiesSetDefault: (slug: string) =>
    callExt<{ default: string }>('identities.set_default', { slug }),
  externalAccountsList: () => callExt<ExternalAccountsResponse>('blip.accounts.list'),
  externalAccountsSetDefault: (accountId: string) =>
    callExt<{ default: string }>('blip.accounts.set_default', { account_id: accountId }),
  externalAccountsRequestCode: (email: string) =>
    callExt('blip.accounts.request_code', { email }),
  externalAccountsLogin: (email: string, code: string) =>
    callExt('blip.accounts.login', { email, code }),
  externalAccountsLogout: (accountId: string) =>
    callExt('blip.accounts.logout', { account_id: accountId }),
  externalAccountsSend: (to: string, paths: string[], accountId?: string | null) =>
    callExt<{ id: string }>('blip.accounts.send', {
      to,
      paths,
      account_id: accountId ?? null,
    }),
  externalAccountsSetPreferred: (userId: string, accountId: string | null) =>
    callExt('blip.accounts.set_preferred', { user_id: userId, account_id: accountId }),
};

/** Built for the browser (served by the FileShare server as a web app). */
export const isWeb = import.meta.env.VITE_TARGET === 'web';

export const api: typeof tauriApi = isWeb ? (webApi as unknown as typeof tauriApi) : tauriApi;

/** Last component of a path, for showing picked files by name. */
export function baseName(path: string): string {
  const trimmed = path.replace(/[\\/]+$/, '');
  const i = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  const name = i >= 0 ? trimmed.slice(i + 1) : trimmed;
  // iOS hands out file:// URLs with percent-encoding.
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
}

export const isMobile = /iPhone|iPad|iPod|Android/i.test(navigator.userAgent);

/** Android's file dialog can't pick a folder. */
export const canPickFolder = !/Android/i.test(navigator.userAgent);

const isIOS = /iPhone|iPad|iPod/i.test(navigator.userAgent);

export async function pickFilesOrFolders(directory: boolean): Promise<string[] | null> {
  if (isWeb) return webPickFiles(directory);
  if (isIOS) {
    // Opens files where they are instead of copying them into the app, so
    // a 30 GB video sends at once and takes no extra space.
    try {
      return await invoke<string[] | null>('pick_in_place', { directory });
    } catch {
      // This build has no in-place picker: use the dialog plugin's.
    }
  }
  const result = await open({
    multiple: !directory,
    directory,
    title: directory ? 'Choose folder to send' : 'Choose files to send',
  });
  if (!result) return null;
  const paths = Array.isArray(result) ? result : [result];
  // iOS deletes the picker's copies when it likes; keep them in app storage.
  return invoke<string[]>('claim_picked', { paths }).catch(() => paths);
}

export async function pickDestinationFolder(defaultPath?: string): Promise<string | null> {
  if (isWeb) return null;
  const result = await open({
    multiple: false,
    directory: true,
    defaultPath: defaultPath || undefined,
    title: 'Choose destination folder',
  });
  if (!result) return null;
  return Array.isArray(result) ? result[0] ?? null : result;
}

export function listenBackendEvents(cb: (ev: BackendEvent) => void): Promise<UnlistenFn> {
  if (isWeb) return Promise.resolve(webListen(cb) as unknown as UnlistenFn);
  return listen<BackendEvent>('fileshare://event', (event) => cb(event.payload));
}

/** The connection to `fileshared` was lost, came back, or is gone. */
export function listenConnection(cb: (state: ConnectionState) => void): Promise<UnlistenFn> {
  if (isWeb) return Promise.resolve(() => {});
  return listen<ConnectionState>('fileshare://connection', (event) => cb(event.payload));
}

export function listenDeepLinks(cb: (uri: string) => void): Promise<UnlistenFn> {
  if (isWeb) return Promise.resolve(() => {});
  return listen<string>('fileshare://deep-link', (event) => cb(event.payload));
}

/** Files shared with the app while it runs (Open with, share sheet, Send to). */
export function listenShared(cb: () => void): Promise<UnlistenFn> {
  let timers: ReturnType<typeof setTimeout>[] = [];
  const onVisible = () => {
    if (document.visibilityState !== 'visible') return;
    // Android copies large shares in the background after bringing the app
    // forward; look again for a few seconds.
    timers.forEach(clearTimeout);
    timers = [0, 1500, 4000, 8000].map((ms) => setTimeout(cb, ms));
  };
  // Phone share sheets stage files and bring the app forward.
  document.addEventListener('visibilitychange', onVisible);
  const stop = () => {
    document.removeEventListener('visibilitychange', onVisible);
    timers.forEach(clearTimeout);
  };
  if (isWeb) return Promise.resolve(stop);
  return listen<void>('fileshare://shared', () => cb()).then((un) => () => {
    stop();
    un();
  });
}

export function listenTraySend(cb: () => void): Promise<UnlistenFn> {
  if (isWeb) return Promise.resolve(() => {});
  return listen<void>('fileshare://tray-send', () => cb());
}

/** A tap on an incoming-offer notification: the offer's transfer ID. */
export function listenOpenOffer(cb: (id: string) => void): Promise<UnlistenFn> {
  if (isWeb) return Promise.resolve(() => {});
  return listen<string>('fileshare://open-offer', (event) => cb(event.payload));
}

export type DragDropPayload =
  | { type: 'enter'; paths: string[]; position: { x: number; y: number } }
  | { type: 'over'; position: { x: number; y: number } }
  | { type: 'drop'; paths: string[]; position: { x: number; y: number } }
  | { type: 'leave' };

/** What the iOS and Android shells send the page while files are dragged
 * over the app (`fileshare-native-drag` events): positions in CSS pixels,
 * and on a drop the files, with a bookmark for each one read in place. */
type NativeDrag =
  | { type: 'enter'; x: number; y: number }
  | { type: 'over'; x: number; y: number }
  | { type: 'leave' }
  | { type: 'drop'; x: number; y: number; items: { path: string; bookmark?: string }[] };

function listenNativeDrag(cb: (payload: DragDropPayload) => void): UnlistenFn {
  const on = (e: Event) => {
    const d = (e as CustomEvent<NativeDrag>).detail;
    if (d.type === 'leave') return cb({ type: 'leave' });
    const position = { x: d.x, y: d.y };
    if (d.type === 'enter') return cb({ type: 'enter', paths: [], position });
    if (d.type === 'over') return cb({ type: 'over', position });
    const items = d.items;
    void invoke<string[]>('take_dropped', { items })
      .catch(() => items.map((i) => i.path))
      .then((paths) => cb({ type: 'drop', paths, position }));
  };
  window.addEventListener('fileshare-native-drag', on);
  return () => window.removeEventListener('fileshare-native-drag', on);
}

export async function listenDragDrop(cb: (payload: DragDropPayload) => void): Promise<UnlistenFn> {
  if (isWeb) return webDragDrop(cb);
  // Tauri reports drops on desktop; on iOS and Android the shell does.
  const native = listenNativeDrag(cb);
  const desktop = await getCurrentWebview().onDragDropEvent((event) => {
    const p = event.payload;
    if (p.type === 'enter') {
      cb({ type: 'enter', paths: p.paths, position: p.position });
    } else if (p.type === 'over') {
      cb({ type: 'over', position: p.position });
    } else if (p.type === 'drop') {
      cb({ type: 'drop', paths: p.paths, position: p.position });
    } else {
      cb({ type: 'leave' });
    }
  });
  return () => {
    native();
    desktop();
  };
}
