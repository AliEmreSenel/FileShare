// The browser build: the same UI on the server's JavaScript client
// (/static/v2/client.js), which talks to other devices through the server's
// rendezvous (WebRTC, or the relay). Contacts and the device name are kept in
// localStorage; the device key in IndexedDB (identity.js).
import type {
  AppConfig,
  BackendEvent,
  BlipStatus,
  CodeWithQr,
  GuiStatus,
  PeerEntry,
  QrPayload,
  SharedBatch,
  TransferStatus,
  TransferSummary,
} from './types';
import { keepStorage, noteTransfer, persistentSink, restoreDownloads } from './web-downloads';
import { qrSvg } from './qr';

type Client = any;
type Listener = (ev: BackendEvent) => void;

interface Contact {
  peer: string;
  name: string | null;
  verified: boolean;
  /** The user named this contact; the peer's own name doesn't replace it. */
  nickname?: boolean;
}

const CONTACTS = 'fileshare.contacts';
const NAME = 'fileshare.name';
const HIDDEN = 'fileshare.hiddenTransfers';
const files = new Map<string, File>();
const listeners = new Set<Listener>();
let nextFile = 0;

interface Lib {
  client: Client;
  identity: any;
  fingerprint: (k: Uint8Array) => string;
  sas: (a: Uint8Array, b: Uint8Array) => string;
  peerBytes: (id: string) => Uint8Array;
  createMemorySink: (cb: (i: number, entry: { path: string }, blob: Blob) => void) => unknown;
  triggerBrowserDownload: (blob: Blob, path: string) => void;
  collectDropSources: (dt: DataTransfer) => Promise<{ path: string; file: File }[]>;
}
let lib: Lib | null = null;
let starting: Promise<Lib> | null = null;

function load<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function save(key: string, value: unknown) {
  localStorage.setItem(key, JSON.stringify(value));
}

const SERVERS = 'fileshare.servers';
const ownServer = () => `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/v2/ws`;

/** `fs.example.org`, `https://fs.example.org` or a full `wss://…/v2/ws` URL. */
export function serverUrl(raw: string): string | null {
  let text = raw.trim();
  if (!text) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `wss://${text}`;
  try {
    const u = new URL(text);
    if (u.protocol === 'https:') u.protocol = 'wss:';
    else if (u.protocol === 'http:') u.protocol = 'ws:';
    if (u.protocol !== 'wss:' && u.protocol !== 'ws:') return null;
    if (u.username || u.password) return null;
    if (u.pathname === '/' || u.pathname === '') u.pathname = '/v2/ws';
    u.hash = '';
    return u.toString();
  } catch {
    return null;
  }
}

/** Servers in order of preference; this page's own server unless changed. */
const servers = (): string[] => {
  const list = load<string[]>(SERVERS, []).map(serverUrl).filter((u): u is string => !!u);
  return list.length ? [...new Set(list)] : [ownServer()];
};

const contacts = () => load<Contact[]>(CONTACTS, []);
const deviceName = () => localStorage.getItem(NAME) || 'Web browser';

function remember(peer: string, name: string | null, verified: boolean) {
  const list = contacts();
  const existing = list.find((c) => c.peer === peer);
  if (existing) {
    existing.name ||= name;
    existing.verified ||= verified;
  } else {
    list.push({ peer, name, verified });
    keepStorage(); // a contact is worth keeping: ask the browser not to evict us
  }
  save(CONTACTS, list);
}

const emit = (ev: BackendEvent) => listeners.forEach((l) => l(ev));

/** A peer told us its name over the encrypted session. */
function learnName(peer: string, name: string) {
  const list = contacts();
  const entry = list.find((x) => x.peer === peer);
  if (!entry || entry.nickname || entry.name === name) return;
  const isNew = !entry.name;
  entry.name = name;
  save(CONTACTS, list);
  emit({ type: 'peer_updated', peer });
  if (isNew) emit({ type: 'warning', id: null, peer, message: `${name} added to your contacts.` });
}

async function start(): Promise<Lib> {
  if (lib) return lib;
  starting ??= (async () => {
    const base = '/static/v2/';
    const [client, identity, bytes] = await Promise.all([
      import(/* @vite-ignore */ `${base}client.js`),
      import(/* @vite-ignore */ `${base}identity.js`),
      import(/* @vite-ignore */ `${base}bytes.js`),
    ]);
    const id = await identity.loadIdentity();
    const c = new client.FileshareClient(id, { rendezvousUrls: servers(), name: deviceName() });
    c.on((ev: any) => {
      switch (ev.type) {
        case 'offerReceived':
          emit({ type: 'offer_received', transfer: summary(ev.transfer) });
          break;
        case 'transferUpdated':
          if (ev.transfer) {
            noteTransfer(ev.transfer);
            emit({ type: 'transfer_updated', transfer: summary(ev.transfer) });
          }
          break;
        case 'fileCompleted':
          emit({ type: 'file_completed', id: ev.id, index: ev.fileIndex, path: '' });
          break;
        case 'sessionUp': {
          // Anyone met through a code (or whom we dialled) becomes a contact.
          const p = c.peers.get(ev.peer);
          if (p?.verified) remember(ev.peer, p.name ?? null, true);
          emit({ type: 'session_up', peer: ev.peer, info: ev.info, suite: '' });
          break;
        }
        case 'peerUpdated':
          learnName(ev.peer, ev.name);
          break;
        case 'sessionDown':
          emit({ type: 'session_down', peer: ev.peer, reason: ev.reason ?? '' });
          break;
        case 'warning':
          emit({ type: 'warning', id: null, peer: ev.peer ?? null, message: ev.message });
          break;
        case 'codeUsed':
          emit({ type: 'code_used', nameplate: ev.nameplate, peer: ev.peer });
          break;
        case 'codeDisabled':
          emit({ type: 'code_burned', nameplate: ev.nameplate });
          break;
      }
    });
    // Downloads cut short by a crash or reload pick up where they stopped.
    await restoreDownloads(c, (path, blob) => client.triggerBrowserDownload(blob, path)).catch(() => 0);
    c.connect().catch(() => {});
    lib = {
      client: c,
      identity: id,
      fingerprint: identity.fingerprint,
      sas: identity.sas,
      peerBytes: bytes.peerBytes,
      createMemorySink: client.createMemorySink,
      triggerBrowserDownload: client.triggerBrowserDownload,
      collectDropSources: client.collectDropSources,
    } satisfies Lib;
    return lib as Lib;
  })();
  return starting;
}

function status(s: string, reason: string | null): TransferStatus {
  const r = reason ?? '';
  switch (s) {
    case 'Rejected':
      return { Rejected: { reason: r } };
    case 'Cancelled':
      return { Cancelled: { by_local: false, reason: r } };
    case 'Failed':
      return { Failed: { reason: r } };
    default:
      return s as TransferStatus;
  }
}

function summary(t: any): TransferSummary {
  const contact = contacts().find((c) => c.peer === t.peer);
  return {
    id: t.id,
    role: t.role,
    peer: t.peer,
    peer_name: contact?.name ?? t.peerName ?? null,
    peer_fingerprint: t.peerFingerprint,
    peer_verified: contact?.verified ?? false,
    sas: t.sas,
    status: status(t.status, t.reason),
    paused_local: t.pausedLocal,
    paused_remote: t.pausedRemote,
    message: t.message ?? null,
    files: t.files.map((f: any) => ({
      index: f.index,
      path: f.path,
      size: f.size,
      root: '',
      mime: null,
      accepted: f.accepted,
      bytes_done: f.bytesDone,
      destination: null,
      complete: f.complete,
      failed: f.failed ?? null,
    })),
    bytes_total: t.bytesTotal,
    bytes_done: t.bytesDone,
    dest_dir: null,
    paths: (t.paths ?? []).map((p: any) => ({
      transport: p?.transport ?? 'webrtc',
      remote: p?.remote ?? '',
      relayed: Boolean(p?.relayed),
    })),
    created_at: Math.floor((t.createdAt ?? Date.now()) / 1000),
  };
}

/** Our relay address on the preferred server (shared in QR codes and links). */
function relayAddress(peer: string) {
  const u = new URL(servers()[0]);
  return `relay+${u.protocol}//${u.host}/${peer}`;
}

function sources(paths: string[]) {
  return paths.map((p) => {
    const file = files.get(p);
    if (!file) throw new Error('That file is no longer available; pick it again.');
    return { path: file.webkitRelativePath || file.name, file };
  });
}

/** Register browser files under ids that read like paths (`web:<n>/<name>`). */
export function registerFiles(list: { path: string; file: File }[] | File[]): string[] {
  return Array.from(list as any[]).map((item) => {
    const file: File = item instanceof File ? item : item.file;
    const name = item instanceof File ? file.webkitRelativePath || file.name : item.path;
    const id = `web:${nextFile++}/${encodeURIComponent(name)}`;
    files.set(id, file);
    return id;
  });
}

/** Take files other apps shared with the installed web app (see sw.js). */
async function takeWebShares(): Promise<SharedBatch[]> {
  if (typeof indexedDB === 'undefined') return [];
  const params = new URLSearchParams(location.search);
  if (params.has('share')) {
    params.delete('share');
    const q = params.toString();
    history.replaceState(null, '', location.pathname + (q ? `?${q}` : '') + location.hash);
  }
  const db = await new Promise<IDBDatabase | null>((resolve) => {
    const req = indexedDB.open('fileshare-share', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('batches', { autoIncrement: true });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => resolve(null);
  });
  if (!db) return [];
  try {
    const rows = await new Promise<{ files: { name: string; type: string; blob: Blob }[] }[]>(
      (resolve, reject) => {
        const tx = db.transaction('batches', 'readwrite');
        const store = tx.objectStore('batches');
        const all = store.getAll();
        all.onsuccess = () => {
          store.clear();
          resolve(all.result ?? []);
        };
        tx.onerror = () => reject(tx.error);
      }
    );
    return rows
      .map((row) => ({
        paths: registerFiles(
          (row.files ?? []).map(
            (f) => new File([f.blob], f.name || 'shared', { type: f.type || f.blob.type || '' })
          )
        ),
        to: null,
      }))
      .filter((b) => b.paths.length > 0);
  } finally {
    db.close();
  }
}

const off = () => Promise.reject(new Error('Not available in the browser'));
const noBlip: BlipStatus = { available: false, enabled: false, level: 'off', logged_in: false, connected: false };

export const webApi = {
  getStatus: async (): Promise<GuiStatus> => {
    const l = await start();
    return {
      peer_id: l.client.peer,
      fingerprint: l.fingerprint(l.identity.publicKey),
      name: deviceName(),
      listen: [],
      discovery: ['rendezvous'],
      version: 'web',
      mode: 'embedded',
      download_dir: 'Downloads',
      state_dir: '',
    };
  },
  listTransfers: async (): Promise<TransferSummary[]> => {
    const l = await start();
    const hidden = new Set(load<string[]>(HIDDEN, []));
    return [...l.client.transfers.keys()]
      .filter((id: string) => !hidden.has(id))
      .map((id: string) => summary(l.client.summary(id)));
  },
  getTransfer: async (id: string) => summary((await start()).client.summary(id)),
  transferMap: async (id: string) => (await start()).client.transferMap(id),
  sendFiles: async (to: string, paths: string[], message?: string | null) => {
    const l = await start();
    return l.client.sendFiles(to, sources(paths), { message: message ?? null });
  },
  acceptTransfer: async (id: string, picked: number[] | null, _dest: string | null) => {
    const l = await start();
    const t = (l.client as any).transfers.get(id);
    const n: number = t?.manifest.files.length ?? 0;
    const accepted = [...new Set(picked ?? [...Array(n).keys()])].filter((i) => i >= 0 && i < n).sort((a, b) => a - b);
    const deliver = (path: string, blob: Blob) => l.triggerBrowserDownload(blob, path);
    // On disk where the browser allows it, so large files don't fill memory
    // and a crash or reload doesn't lose what already arrived.
    const sink =
      (t && (await persistentSink(id, t, accepted, deliver))) ??
      l.createMemorySink((_i, entry, blob) => deliver(entry.path, blob));
    await l.client.acceptTransfer(id, { files: accepted, sink });
  },
  rejectTransfer: async (id: string) => (await start()).client.rejectTransfer(id, 'declined'),
  pauseTransfer: async (id: string) => (await start()).client.pauseTransfer(id),
  resumeTransfer: async (id: string) => (await start()).client.resumeTransfer(id),
  retryTransfer: async (id: string) => (await start()).client.retryTransfer(id),
  setTransferLimit: off,
  setFilePriority: off,
  allowMetered: off,
  getActivity: off,
  cancelTransfer: async (id: string) => (await start()).client.cancelTransfer(id, 'cancelled'),
  removeTransfer: async (id: string) => save(HIDDEN, [...load<string[]>(HIDDEN, []), id]),
  listPeers: async (): Promise<PeerEntry[]> =>
    contacts().map((c) => ({
      peer: c.peer,
      name: c.name,
      handle: null,
      verified: c.verified,
      auto_accept: false,
      dest_dir: null,
      addresses: [relayAddress(c.peer)],
      last_seen: 0,
    })),
  listNearbyPeers: async () => [],
  updatePeer: async (input: { peer: string; name?: string | null; verified?: boolean | null }) => {
    const list = contacts();
    const c = list.find((x) => x.peer === input.peer);
    if (!c) return;
    if (input.name != null) {
      c.name = input.name || null;
      c.nickname = !!input.name;
    }
    if (input.verified != null) c.verified = input.verified;
    save(CONTACTS, list);
  },
  addPeer: async (peer: string, _addresses: string[], name?: string | null) => remember(peer, name ?? null, false),
  removePeer: async (peer: string) => save(CONTACTS, contacts().filter((c) => c.peer !== peer)),
  blockPeer: (_p: string, _b: boolean) => off(),
  revokeCode: async (code: string) => {
    if (lib) lib.client.revokeCode(code.split('-')[0]);
  },
  openPath: (_p: string) => off(),
  revealPath: (_p: string) => off(),
  restartApp: async () => location.reload(),
  peerSas: async (peer: string) => {
    const l = await start();
    return l.sas(l.identity.publicKey, l.peerBytes(peer));
  },
  createCode: async (ttlSecs?: number | null): Promise<CodeWithQr> => {
    const slot = await (await start()).client.createCode((ttlSecs ?? 600) * 1000);
    // A web link: any phone camera opens it (in the app or the browser),
    // and the code stays in the # part, which never reaches the server.
    const link = `${location.origin}/#code=${slot.code}`;
    return { code: slot.code, qr_uri: link, qr_svg: qrSvg(link) };
  },
  pairCode: async (code: string) => {
    const l = await start();
    const peer: string = await l.client.pairWithCode(code);
    remember(peer, l.client.peers.get(peer)?.name ?? null, true);
    return peer;
  },
  myQr: async (): Promise<QrPayload> => {
    const l = await start();
    const uri = `fileshare://peer/${l.client.peer}?a=${encodeURIComponent(relayAddress(l.client.peer))}&n=${encodeURIComponent(deviceName())}`;
    return { uri, svg: qrSvg(uri) };
  },
  importQr: async (uri: string) => {
    const u = new URL(uri.trim());
    const id = u.pathname.replace(/^\/+/, '');
    if (u.host === 'code') return webApi.pairCode(decodeURIComponent(id));
    if (u.host !== 'peer' || !/^[a-z2-7]{52}$/.test(id)) throw new Error('Not a FileShare link');
    remember(id, u.searchParams.get('n'), false);
    return id;
  },
  getConfig: async (): Promise<AppConfig> =>
    ({
      node: { display_name: deviceName() },
      discovery: { rendezvous: true, rendezvous_servers: servers() },
    }) as unknown as AppConfig,
  setConfig: async (key: string, value: unknown): Promise<AppConfig> => {
    if (key === 'discovery.rendezvous_servers') {
      const list = (Array.isArray(value) ? value : [])
        .map((v) => serverUrl(String(v)))
        .filter((u): u is string => !!u);
      const before = servers().join(' ');
      if (list.length && list.join(' ') !== ownServer()) save(SERVERS, list);
      else localStorage.removeItem(SERVERS);
      const busy = lib
        ? [...lib.client.transfers.values()].some((t: any) =>
            ['Active', 'Offered', 'AwaitingDecision'].includes(t.status)
          )
        : false;
      // Reconnect through the new servers now, unless that would cut off a
      // running transfer; then the change applies when the page next loads.
      if (servers().join(' ') !== before && lib && !busy) {
        lib.client.close();
        lib = null;
        starting = null;
        void start();
      }
    }
    if (key === 'node.display_name') {
      if (value) localStorage.setItem(NAME, String(value));
      else localStorage.removeItem(NAME);
      if (lib) {
        lib.client.name = deviceName();
        lib.client.setName(deviceName());
      }
    }
    return webApi.getConfig();
  },
  previewOfferPaths: async (_d: string, rel: string[]) => rel,
  takePendingDeepLinks: async () => {
    // Links like https://<server>/#code=12-alpha-beta open the app and
    // pair. The code lives in the fragment, which browsers never send to
    // the server: whoever learns a code can try to pair with it first.
    const code = new URLSearchParams(location.hash.slice(1)).get('code');
    if (!code) return [];
    history.replaceState(null, '', location.pathname);
    return [`fileshare://code/${code}`];
  },
  takePendingSharedPaths: async () => (await takeWebShares()).flatMap((b) => b.paths),
  takePendingShare: takeWebShares,
  blipStatus: async () => noBlip,
  blipRequestCode: (_e: string) => off(),
  blipLogin: (_c: string) => off(),
  blipLogout: () => off(),
  blipSetLevel: (_l: string) => off(),
  blipPeople: async () => [],
  blipSearch: async (_q: string) => [],
  blipSaveContact: (_u: string, _n: string) => off(),
  blipForgetContact: (_u: string) => off(),
  blipSend: (_u: string, _p: string[]) => off(),
  callExt: async (_method: string, _params?: Record<string, unknown>) => off(),
  bluetoothStatus: () => off(),
  bluetoothDevices: async (_scan?: boolean) => [],
  bluetoothShare: (_p: string[]) => off(),
  pluginList: async () => [],
  pluginFetch: (_from: string) => off(),
  pluginInstall: (_token: number) => off(),
  pluginRemove: (_id: string) => off(),
  pluginAct: (_id: string, _action: string, _on?: boolean | null) => off(),
  relayList: async () => ({ relays: [], groups: [], starred: [] }),
  relayDiscover: async () => ({ discovered: [] }),
  relayStar: async () => off(),
  relaySetGroups: async () => off(),
  relayAdd: async () => off(),
  relayRemove: async () => off(),
  relayStatus: async () => ({ device: '', passes: [], servers: [], serving: null }),
  relayPassIssue: async () => off(),
  relayPassAdd: async () => off(),
  relayPassRemove: async () => off(),
  identitiesList: async () => ({ default: 'default', identities: [] }),
  identitiesCreate: async () => off(),
  identitiesRename: async () => off(),
  identitiesDelete: async () => off(),
  identitiesSetDefault: async () => off(),
  externalAccountsList: async () => ({ default: null, accounts: [], preferred_accounts: {} }),
  externalAccountsSetDefault: async () => off(),
  externalAccountsRequestCode: async () => off(),
  externalAccountsLogin: async () => off(),
  externalAccountsLogout: async () => off(),
  externalAccountsSend: async () => off(),
  externalAccountsSetPreferred: async () => off(),
};

export function webListen(cb: Listener) {
  listeners.add(cb);
  void start();
  return () => listeners.delete(cb);
}

export function webPickFiles(directory: boolean): Promise<string[] | null> {
  return new Promise((resolve) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.multiple = true;
    if (directory) input.webkitdirectory = true;
    input.onchange = () => resolve(input.files?.length ? registerFiles(Array.from(input.files)) : null);
    input.oncancel = () => resolve(null);
    input.click();
  });
}

/** Files dropped on the page, as the desktop app's drag-and-drop events. */
export function webDragDrop(
  cb: (
    p:
      | { type: 'over'; position: { x: number; y: number } }
      | { type: 'drop'; paths: string[]; position: { x: number; y: number } }
      | { type: 'leave' }
  ) => void
) {
  const over = (e: DragEvent) => {
    if (!e.dataTransfer?.types.includes('Files')) return;
    e.preventDefault();
    cb({ type: 'over', position: { x: e.clientX, y: e.clientY } });
  };
  const leave = (e: DragEvent) => {
    if (!e.relatedTarget) cb({ type: 'leave' });
  };
  const drop = async (e: DragEvent) => {
    if (!e.dataTransfer) return;
    e.preventDefault();
    const position = { x: e.clientX, y: e.clientY };
    const l = await start();
    const found = await l.collectDropSources(e.dataTransfer).catch(() => []);
    cb({ type: 'drop', paths: registerFiles(found), position });
  };
  window.addEventListener('dragover', over);
  window.addEventListener('dragleave', leave);
  window.addEventListener('drop', drop);
  return () => {
    window.removeEventListener('dragover', over);
    window.removeEventListener('dragleave', leave);
    window.removeEventListener('drop', drop);
  };
}
