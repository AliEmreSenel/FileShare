import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import { open } from '@tauri-apps/plugin-dialog';
import { webApi, webDragDrop, webListen, webPickFiles } from './web';
import type {
  AppConfig,
  BackendEvent,
  BlipPerson,
  BlipStatus,
  ChunkMap,
  CodeWithQr,
  GuiStatus,
  PeerEntry,
  PeerRecord,
  QrPayload,
  TransferSummary,
} from './types';

const tauriApi = {
  getStatus: () => invoke<GuiStatus>('get_status'),
  listTransfers: () => invoke<TransferSummary[]>('list_transfers'),
  getTransfer: (id: string) => invoke<TransferSummary>('get_transfer', { id }),
  transferChunks: (id: string) => invoke<ChunkMap[]>('transfer_chunks', { id }),
  sendFiles: (to: string, paths: string[], message?: string | null) =>
    invoke<string>('send_files', { to, paths, message: message ?? null }),
  acceptTransfer: (id: string, files: number[] | null, destDir: string | null) =>
    invoke<void>('accept_transfer', { id, files, destDir }),
  rejectTransfer: (id: string, reason?: string | null) =>
    invoke<void>('reject_transfer', { id, reason: reason ?? null }),
  pauseTransfer: (id: string) => invoke<void>('pause_transfer', { id }),
  resumeTransfer: (id: string) => invoke<void>('resume_transfer', { id }),
  retryTransfer: (id: string) => invoke<void>('retry_transfer', { id }),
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
  }) => invoke<void>('update_peer', { input }),
  addPeer: (peer: string, addresses: string[], name?: string | null) =>
    invoke<void>('add_peer', { peer, addresses, name: name ?? null }),
  removePeer: (peer: string) => invoke<void>('remove_peer', { peer }),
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
  blipStatus: () => invoke<BlipStatus>('blip_status'),
  blipRequestCode: (email: string) => invoke<void>('blip_request_code', { email }),
  blipLogin: (code: string) => invoke<BlipStatus>('blip_login', { code }),
  blipLogout: () => invoke<void>('blip_logout'),
  blipPeople: () => invoke<BlipPerson[]>('blip_people'),
  blipSearch: (query: string) => invoke<BlipPerson[]>('blip_search', { query }),
  blipSaveContact: (userId: string, name: string) =>
    invoke<void>('blip_save_contact', { userId, name }),
  blipForgetContact: (userId: string) => invoke<void>('blip_forget_contact', { userId }),
  blipSend: (userId: string, paths: string[]) =>
    invoke<string>('blip_send', { userId, paths }),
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

export async function pickFilesOrFolders(directory: boolean): Promise<string[] | null> {
  if (isWeb) return webPickFiles(directory);
  const result = await open({
    multiple: !directory,
    directory,
    title: directory ? 'Choose folder to send' : 'Choose files to send',
  });
  if (!result) return null;
  return Array.isArray(result) ? result : [result];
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

export function listenDeepLinks(cb: (uri: string) => void): Promise<UnlistenFn> {
  if (isWeb) return Promise.resolve(() => {});
  return listen<string>('fileshare://deep-link', (event) => cb(event.payload));
}

export function listenTraySend(cb: () => void): Promise<UnlistenFn> {
  if (isWeb) return Promise.resolve(() => {});
  return listen<void>('fileshare://tray-send', () => cb());
}

export type DragDropPayload =
  | { type: 'enter'; paths: string[]; position: { x: number; y: number } }
  | { type: 'over'; position: { x: number; y: number } }
  | { type: 'drop'; paths: string[]; position: { x: number; y: number } }
  | { type: 'leave' };

export function listenDragDrop(cb: (payload: DragDropPayload) => void): Promise<UnlistenFn> {
  if (isWeb) return Promise.resolve(webDragDrop(cb));
  return getCurrentWebview().onDragDropEvent((event) => {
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
}
