// FileShare in a browser: the same program as everywhere else, compiled to
// WebAssembly (crates/fileshare-web). It runs in workers; this is what it needs
// a page for, and how the page asks it for things.
import type { DragDrop, Host } from '../lib/host';
import { codeLink } from '../lib/qr';
import type { BackendEvent, ConnectionState, SharedBatch, TransferSummary } from '../lib/types';
import type { EngineStart, FromEngine } from './engine.worker';
import type { PageRequest } from './files.worker';
import program from './fileshare.wasm?url';
import { decode, encode, In, Out, type Message } from './messages';
import { apart, dropped, tops, type Picked } from './picked';
import { makePeer, type Peer } from './rtc';

/** The server this page is from. */
const server = () => `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/v2/ws`;

// ---- What the app listens to ------------------------------------------------

interface Heard {
  event: BackendEvent;
  connection: ConnectionState;
  /** A tap on an offer's notification: its transfer. */
  offer: string;
}
const listeners: { [K in keyof Heard]: Set<(what: Heard[K]) => void> } = {
  event: new Set(),
  connection: new Set(),
  offer: new Set(),
};
let connection: ConnectionState = 'back';

const listen =
  <K extends keyof Heard>(to: K) =>
  async (cb: (what: Heard[K]) => void) => {
    listeners[to].add(cb);
    if (to === 'connection' && connection !== 'back') (cb as (c: ConnectionState) => void)(connection);
    return () => void listeners[to].delete(cb);
  };

function emit<K extends keyof Heard>(to: K, what: Heard[K]) {
  if (to === 'connection') connection = what as ConnectionState;
  for (const cb of listeners[to]) cb(what);
}

// ---- The program ------------------------------------------------------------

/** A question to the program or the files, until it's answered. */
interface Question {
  resolve(answer: unknown): void;
  reject(why: Error): void;
}

class Running {
  private engine = new Worker(new URL('./engine.worker.ts', import.meta.url), { type: 'module' });
  private files: MessagePort;
  private questions = new Map<number, Question>();
  private next = 1;
  private peers = new Map<number, Peer>();
  /** Why it runs no more. */
  private over: string | null = null;
  readonly started: Promise<void>;

  constructor(private onCrash: (why: string) => void) {
    const { port1, port2 } = new MessageChannel();
    this.files = port1;
    port1.onmessage = ({ data }) => this.answer(data.answer)?.resolve(data.file);
    this.started = new Promise((resolve, reject) =>
      this.questions.set(0, { resolve: resolve as () => void, reject }),
    );
    this.engine.onmessage = ({ data }: MessageEvent<FromEngine>) =>
      'crashed' in data ? this.crashed(data.crashed) : this.hear(data);
    this.engine.onerror = (e) => this.crashed(e.message || 'a part of it could not be loaded');
    const start: EngineStart = {
      program: new URL(program, location.href).href,
      files: port2,
      around: {
        server: server(),
        page: location.origin,
        threads: Math.min(8, Math.max(2, navigator.hardwareConcurrency || 4)),
      },
      env: { HOSTNAME: 'Web browser' },
    };
    this.engine.postMessage(start, [port2]);
  }

  call(name: string, args: object): Promise<unknown> {
    return this.ask((id) => this.tell({ kind: In.Call, id, data: encode(JSON.stringify({ name, args })) }));
  }

  /** Of the files: the ones the user picked, and the ones that came in. */
  file(what: { add: Picked[]; at: string } | { get: string } | { remove: string }): Promise<File | null> {
    return this.ask((answer) => this.files.postMessage({ ...what, answer } as PageRequest)) as Promise<File | null>;
  }

  stop(why: string) {
    this.over = why;
    this.engine.terminate();
    for (const peer of this.peers.values()) peer.stop();
    for (const { reject } of this.questions.values()) reject(new Error(why));
    this.questions.clear();
    busy.clear();
  }

  private crashed(why: string) {
    if (this.over) return;
    why = `FileShare stopped: ${why}`;
    console.error(why);
    this.stop(why);
    this.onCrash(why);
  }

  private ask(how: (id: number) => void) {
    return new Promise((resolve, reject) => {
      if (this.over) return reject(new Error(this.over));
      const id = this.next++;
      this.questions.set(id, { resolve, reject });
      how(id);
    });
  }

  private answer(id: number) {
    const question = this.questions.get(id);
    this.questions.delete(id);
    return question;
  }

  private tell(m: Message) {
    this.engine.postMessage(m, [m.data]);
  }

  private hear(m: Message) {
    const value = () => JSON.parse(decode(m.data));
    switch (m.kind) {
      case Out.Started: {
        const why = value();
        const start = this.answer(0);
        if (why) start?.reject(new Error(why));
        else start?.resolve(null);
        break;
      }
      case Out.Answer:
        this.answer(m.id)?.resolve(value());
        break;
      case Out.Refusal:
        this.answer(m.id)?.reject(new Error(decode(m.data)));
        break;
      case Out.Event:
        heard(value());
        break;
      case Out.Notify:
        void notify(value());
        break;
      case Out.MakePeer:
        try {
          this.peers.set(m.id, makePeer(m.id, m.data, (said) => this.fromPeer(said)));
        } catch {
          // This browser has no WebRTC, or it's turned off.
          this.tell({ kind: In.Closed, id: m.id, data: new ArrayBuffer(0) });
        }
        break;
      default:
        this.peers.get(m.id)?.hear(m);
        if (m.kind === Out.Close) this.peers.delete(m.id);
    }
  }

  private fromPeer(m: Message) {
    if (m.kind === In.Closed) this.peers.delete(m.id);
    this.tell(m);
  }
}

let running: Promise<Running> | null = null;

async function call<T>(name: string, args: object = {}): Promise<T> {
  try {
    return (await (await (running ??= start())).call(name, args)) as T;
  } catch (e) {
    // As the desktop app says it.
    throw e instanceof Error ? e.message : e;
  }
}

async function start(): Promise<Running> {
  try {
    return await run();
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    if (typeof connection === 'string') emit('connection', { stopped: `FileShare can't run here. ${why}` });
    throw e;
  }
}

async function run(): Promise<Running> {
  if (!globalThis.crossOriginIsolated || !navigator.storage?.getDirectory || !navigator.locks) {
    throw new Error(
      isSecureContext
        ? "This browser is too old for it, or keeps nothing in private windows."
        : 'It needs a secure connection. Open this page with https.',
    );
  }
  await onlyTab();
  const it = new Running((stopped) => emit('connection', { stopped }));
  await it.started;
  void handOver(it);
  if (connection !== 'back') emit('connection', 'back');
  return it;
}

// ---- One tab at a time: they would write to the same files --------------------

const tabs = new BroadcastChannel('fileshare');
const NAME = 'fileshare';

/** Wait until no other tab has it. */
async function onlyTab() {
  const have = await new Promise<boolean>((resolve) => {
    void navigator.locks.request(NAME, { ifAvailable: true }, (lock) => {
      resolve(!!lock);
      return lock ? untilAsked() : undefined;
    });
  });
  if (have) return;
  emit('connection', 'elsewhere');
  await new Promise<void>((resolve) => {
    void navigator.locks.request(NAME, () => {
      resolve();
      return untilAsked();
    });
  });
}

/** Another tab wants it: leave it to that one, and wait in turn. */
async function untilAsked() {
  await new Promise((resolve) => (tabs.onmessage = resolve));
  tabs.onmessage = null;
  const ours = running;
  running = null;
  (await ours?.catch(() => null))?.stop('FileShare is open in another tab.');
  // After the lock is let go.
  setTimeout(() => (running ??= start()));
}

// ---- Files --------------------------------------------------------------------

let picks = 0;

/** Paths for the program to files that stay where they are. */
async function pathsOf(files: Picked[]): Promise<string[]> {
  const it = await (running ??= start());
  const paths: string[] = [];
  for (const together of apart(files)) {
    const at = `picked/${++picks}`;
    await it.file({ add: together, at });
    paths.push(...tops(together).map((name) => `/${at}/${name}`));
  }
  return paths;
}

const asPicked = (files: Iterable<File>) =>
  [...files].map((file) => ({ path: file.webkitRelativePath || file.name, file }));

function pickFiles(directory: boolean): Promise<string[] | null> {
  return new Promise((resolve, reject) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.multiple = true;
    input.webkitdirectory = directory;
    input.onchange = () =>
      input.files?.length ? pathsOf(asPicked(input.files)).then(resolve, reject) : resolve(null);
    input.oncancel = () => resolve(null);
    input.click();
  });
}

/** Files dropped on the page, as the desktop app says it. */
async function listenDrops(cb: (p: DragDrop) => void) {
  const position = (e: DragEvent) => ({ x: e.clientX, y: e.clientY });
  const over = (e: DragEvent) => {
    if (!e.dataTransfer?.types.includes('Files')) return;
    e.preventDefault();
    cb({ type: 'over', position: position(e) });
  };
  const leave = (e: DragEvent) => {
    if (!e.relatedTarget) cb({ type: 'leave' });
  };
  const drop = async (e: DragEvent) => {
    if (!e.dataTransfer?.types.includes('Files')) return;
    e.preventDefault();
    const at = position(e);
    const paths = await dropped(e.dataTransfer).then(pathsOf).catch(() => []);
    cb({ type: 'drop', paths, position: at });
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

/** Files that other apps shared with this one, once it's installed. They wait
 * where web-public/sw.js left them. */
async function takeShared(): Promise<SharedBatch[]> {
  const params = new URLSearchParams(location.search);
  if (params.has('share')) history.replaceState(null, '', location.pathname + location.hash);
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const asked = indexedDB.open('fileshare-share', 1);
    asked.onupgradeneeded = () => asked.result.createObjectStore('batches', { autoIncrement: true });
    asked.onsuccess = () => resolve(asked.result);
    asked.onerror = () => reject(asked.error);
  });
  const batches = await new Promise<{ files: { name: string; blob: Blob }[] }[]>((resolve, reject) => {
    const change = db.transaction('batches', 'readwrite');
    const all = change.objectStore('batches').getAll();
    change.objectStore('batches').clear();
    change.oncomplete = () => resolve(all.result);
    change.onerror = () => reject(change.error);
  }).finally(() => db.close());
  const files = batches.flatMap((b) => b.files).map(({ name, blob }) => ({ path: name, file: new File([blob], name) }));
  return files.length > 0 ? [{ paths: await pathsOf(files), to: null }] : [];
}

// What comes in is first written to FileShare's own storage, and handed to the
// browser as a download once it's complete. The browser needs a while to copy
// it, and doesn't say when it has.
const KEPT = 'fileshare.saved';
const COPIED_AFTER = 30 * 60_000;
/** When each was handed over. */
const saved = (): Record<string, number> => JSON.parse(localStorage.getItem(KEPT) ?? '{}');
const keep = (all: Record<string, number>) => localStorage.setItem(KEPT, JSON.stringify(all));

/** Save a file that came in to where the browser saves files. */
async function save(path: string) {
  const file = await (await running!).file({ get: path });
  if (!file) throw 'FileShare no longer has it. Look in your downloads.';
  const link = document.createElement('a');
  link.href = URL.createObjectURL(file);
  link.download = path.slice(path.lastIndexOf('/') + 1);
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
  keep({ ...saved(), [path]: Date.now() });
}

/** Save what isn't yet, and make room for more. */
async function handOver(it: Running) {
  const all = (await it.call('list_transfers', {})) as TransferSummary[];
  const known = saved();
  for (const { role, files } of all) {
    for (const f of files) {
      if (role === 'Receiver' && f.complete && f.destination && !known[f.destination]) {
        // Those from long ago are gone.
        await save(f.destination).catch(() => {});
      }
    }
  }
  const sweep = async () => {
    for (const [path, at] of Object.entries(saved())) {
      if (Date.now() - at < COPIED_AFTER) continue;
      await it.file({ remove: path });
      const { [path]: _, ...others } = saved();
      keep(others);
    }
  };
  await sweep();
  setInterval(() => void sweep(), 5 * 60_000);
}

// ---- Events -------------------------------------------------------------------

/** Transfers that stop if the page is closed now. */
const busy = new Set<string>();
window.addEventListener('beforeunload', (e) => busy.size > 0 && e.preventDefault());

function heard(event: BackendEvent) {
  if (event.type === 'file_completed') void save(event.path).catch(() => {});
  if (event.type === 'transfer_updated') {
    const { id, status } = event.transfer;
    if (status === 'Active') busy.add(id);
    else busy.delete(id);
  }
  // There's something to lose now.
  if (event.type === 'session_up') void navigator.storage.persist();
  emit('event', event);
}

const canNotify = () => 'Notification' in window && Notification.permission === 'granted';

async function notify({ id, title, body }: { id: string; title: string; body: string }) {
  if (!canNotify() || document.hasFocus()) return;
  // Phones only show those of a service worker.
  const worker = await navigator.serviceWorker?.getRegistration();
  if (worker) await worker.showNotification(title, { body, tag: id, icon: '/icon-192.png' });
  else new Notification(title, { body, tag: id }).onclick = () => (window.focus(), emit('offer', id));
}
navigator.serviceWorker?.addEventListener('message', ({ data }) => emit('offer', data));

/** Links to this page with a code (`/#code=…`). What's after the # is never
 * sent to the server. */
function takeLink(): string[] {
  const link = codeLink(new URL(location.href));
  if (link) history.replaceState(null, '', location.pathname);
  return link ? [link] : [];
}

const never = async () => () => {};

export const host: Host = {
  call,
  isMac: false,
  isMobile: matchMedia('(pointer: coarse)').matches,
  canPickFolder: 'webkitdirectory' in HTMLInputElement.prototype,
  pickFilesOrFolders: pickFiles,
  pickDestinationFolder: async () => null,
  openPath: async (path) => save(await call('received_path', { path })),
  revealPath: async () => {},
  restart: async () => (connection === 'elsewhere' ? tabs.postMessage(null) : location.reload()),
  takeLinks: async () => takeLink(),
  takeShared,
  listenBackendEvents: listen('event'),
  listenConnection: listen('connection'),
  listenDeepLinks: async (cb) => {
    window.addEventListener('hashchange', cb);
    return () => window.removeEventListener('hashchange', cb);
  },
  // Sharing opens the page anew.
  listenShared: never,
  listenTraySend: never,
  listenOpenOffer: listen('offer'),
  listenDragDrop: listenDrops,
  canNotify: async () => canNotify(),
  askToNotify: async () => void (await Notification.requestPermission()),
};
