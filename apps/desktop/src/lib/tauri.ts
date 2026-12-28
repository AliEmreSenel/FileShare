// The desktop and phone apps.
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import { open } from '@tauri-apps/plugin-dialog';
import { isPermissionGranted, requestPermission } from '@tauri-apps/plugin-notification';
import type { DragDrop, Host, Unlisten } from './host';

/** The system, as Rust calls it (src-tauri/src/lib.rs). */
const os = (globalThis as { __FILESHARE_OS__?: string }).__FILESHARE_OS__;
const isIOS = os === 'ios';

async function pickFilesOrFolders(
  directory: boolean,
  title = directory ? 'Choose folder to send' : 'Choose files to send',
): Promise<string[] | null> {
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
    title,
  });
  if (!result) return null;
  const paths = Array.isArray(result) ? result : [result];
  // iOS deletes the picker's copies when it likes; keep them in app storage.
  return invoke<string[]>('claim_picked', { paths }).catch(() => paths);
}

async function pickDestinationFolder(defaultPath?: string): Promise<string | null> {
  return open({
    multiple: false,
    directory: true,
    defaultPath: defaultPath || undefined,
    title: 'Choose destination folder',
  });
}

async function listenShared(cb: () => void): Promise<Unlisten> {
  // Phone share sheets stage files and bring the app forward. Android copies
  // them only then, and says when it's done.
  const onVisible = () => document.visibilityState === 'visible' && cb();
  document.addEventListener('visibilitychange', onVisible);
  window.addEventListener('fileshare-shared', cb);
  const un = await listen<void>('fileshare://shared', () => cb());
  return () => {
    document.removeEventListener('visibilitychange', onVisible);
    window.removeEventListener('fileshare-shared', cb);
    un();
  };
}

/** What the iOS and Android shells send the page while files are dragged
 * over the app (`fileshare-native-drag` events): positions in CSS pixels,
 * and on a drop the files, with a bookmark for each one read in place. */
type NativeDrag =
  | { type: 'enter'; x: number; y: number }
  | { type: 'over'; x: number; y: number }
  | { type: 'leave' }
  | { type: 'drop'; x: number; y: number; items: { path: string; bookmark?: string }[]; failed?: number };

function listenNativeDrag(cb: (p: DragDrop) => void): Unlisten {
  const on = (e: Event) => {
    const d = (e as CustomEvent<NativeDrag>).detail;
    if (d.type === 'leave') return cb({ type: 'leave' });
    const position = { x: d.x, y: d.y };
    if (d.type === 'enter') return cb({ type: 'enter', paths: [], position });
    if (d.type === 'over') return cb({ type: 'over', position });
    const { items, failed } = d;
    void invoke<string[]>('take_dropped', { items })
      .catch(() => items.map((i) => i.path))
      .then((paths) => cb({ type: 'drop', paths, position, failed }));
  };
  window.addEventListener('fileshare-native-drag', on);
  return () => window.removeEventListener('fileshare-native-drag', on);
}

/** Tauri calls every position physical, but only Windows reports it that way:
 * macOS and Linux give CSS pixels. Guessing would find someone else. */
function cssPosition({ x, y }: { x: number; y: number }): { x: number; y: number } {
  const scale = /Windows/i.test(navigator.userAgent) ? window.devicePixelRatio || 1 : 1;
  return { x: x / scale, y: y / scale };
}

async function listenDragDrop(cb: (p: DragDrop) => void): Promise<Unlisten> {
  // Tauri reports drops on desktop; on iOS and Android the shell does.
  const native = listenNativeDrag(cb);
  const desktop = await getCurrentWebview().onDragDropEvent((event) => {
    const p = event.payload;
    if (p.type === 'enter') {
      cb({ type: 'enter', paths: p.paths, position: cssPosition(p.position) });
    } else if (p.type === 'over') {
      cb({ type: 'over', position: cssPosition(p.position) });
    } else if (p.type === 'drop') {
      cb({ type: 'drop', paths: p.paths, position: cssPosition(p.position) });
    } else {
      cb({ type: 'leave' });
    }
  });
  return () => {
    native();
    desktop();
  };
}

export const host: Host = {
  call: (name, args = {}) => invoke('call', { name, args }),
  isMobile: isIOS || os === 'android',
  // Android's file dialog can't pick a folder.
  canPickFolder: os !== 'android',
  pickFilesOrFolders,
  pickDestinationFolder,
  openPath: (id, path) => invoke('open_path', { id, path }),
  freeSpace: (path) => invoke('free_space', { path }),
  revealPath: (id, path) => invoke('reveal_path', { id, path }),
  startAtLogin: (on) => invoke('start_at_login', { on }),
  restart: () => invoke('restart_app'),
  takeLinks: () => invoke('take_pending_deep_links'),
  takeShared: () => invoke('take_pending_share'),
  listenBackendEvents: (cb) => listen('fileshare://event', (event) => cb(event.payload as never)),
  listenConnection: (cb) => listen('fileshare://connection', (event) => cb(event.payload as never)),
  listenDeepLinks: (cb) => listen('fileshare://deep-link', () => cb()),
  listenShared,
  listenTraySend: (cb) => listen<void>('fileshare://tray-send', () => cb()),
  // They come as links: the app may only just be starting.
  listenOpenOffer: async () => () => {},
  listenDragDrop,
  mayNotify: async () => ((await isPermissionGranted()) ? 'yes' : 'ask'),
  askToNotify: async () => ((await requestPermission()) === 'granted' ? 'yes' : 'no'),
};
