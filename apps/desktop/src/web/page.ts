// FileShare in a browser: the same program as everywhere else, compiled to
// WebAssembly (crates/fileshare-web). It runs in workers; this is what it needs
// a page for, and how the page asks it for things.
import type { DragDrop, Host, MayNotify } from '../lib/host';
import { codeLink } from '../lib/qr';
import type { BackendEvent, ConnectionState, FileSummary, SharedBatch, TransferSummary } from '../lib/types';
import type { EngineStart, FromEngine } from './engine.worker';
import type { PageRequest } from './files.worker';
import program from './fileshare.wasm?url';
import { decode, encode, In, Out, type Message } from './messages';
import { apart, dropped, tops, type Picked } from './picked';
import { handing, handOver, save, saveFile, thereNow, tidy } from './received';
import { makePeer, type Peer } from './rtc';
import { Turns } from './turns';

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

/** A question to the program or its files, until it's answered. */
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
    port1.onmessage = ({ data }) => this.answer(data)?.resolve(null);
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

  /** Files that the user picked. */
  add(files: Picked[], at: string) {
    return this.ask((answer) => this.files.postMessage({ add: files, at, answer } satisfies PageRequest));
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
let latest: Running | null = null;

// Safari keeps a page that one leaves, with all its workers and open files, for
// when the user comes back: no other could start.
window.addEventListener('pagehide', (e) => e.persisted && latest?.stop('This page was left.'));
window.addEventListener('pageshow', (e) => e.persisted && location.reload());

/** Another tab took it from this one: what's pressed here now isn't to happen
 * once it's back, hours later. */
let taken = false;

/** FileShare in this tab, once it's this one's turn. */
async function here(): Promise<Running> {
  if (taken) throw new Error('FileShare is open in another tab.');
  return (running ??= start());
}

async function call<T>(name: string, args: object = {}): Promise<T> {
  try {
    return (await (await here()).call(name, args)) as T;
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
  if (
    !globalThis.crossOriginIsolated ||
    !navigator.storage?.getDirectory ||
    !navigator.locks ||
    !('move' in FileSystemFileHandle.prototype)
  ) {
    throw new Error(
      isSecureContext
        ? 'This browser is too old for it, or keeps nothing in private windows. Open this page in the one you usually use.'
        : 'It needs a secure connection. Open this page with https.',
    );
  }
  await onlyTab();
  const it = (latest = new Running((stopped) => emit('connection', { stopped })));
  await it.started;
  void receivedBefore(it).catch(() => {});
  if (connection !== 'back') emit('connection', 'back');
  return it;
}

// ---- One tab at a time ----------------------------------------------------------

const turns = new Turns(new BroadcastChannel('fileshare'), navigator.locks);
/** Kept while the page loads anew: FileShare was wanted in this tab. */
const WANTED = 'fileshare.here';

/** Wait until no other tab has it. */
async function onlyTab() {
  const waited = await turns.turn(
    () => {
      emit('connection', 'elsewhere');
      if (sessionStorage.getItem(WANTED)) useHere();
    },
    async () => {
      const ours = running;
      running = null;
      taken = true;
      (await ours?.catch(() => null))?.stop('FileShare is open in another tab.');
      // Behind the one that asked.
      setTimeout(() => (running ??= start()));
    },
  );
  taken = false;
  sessionStorage.removeItem(WANTED);
  clearTimeout(noAnswer);
  if (!waited || !(await outdated())) return;
  // The others may have run a newer one by now, which keeps its files its way.
  if (turns.mine) sessionStorage.setItem(WANTED, '1');
  location.reload();
  await new Promise(() => {});
}

let noAnswer: ReturnType<typeof setTimeout> | undefined;
/** The user wants it in this tab. */
function useHere() {
  void turns.here();
  clearTimeout(noAnswer);
  // Phones stop tabs in the background, which hear nothing then.
  noAnswer = setTimeout(() => emit('connection', 'asleep'), 5_000);
}

/** Whether the server has another version than this page's. */
async function outdated() {
  const ours = document.querySelector<HTMLScriptElement>('script[type=module]')?.src ?? location.href;
  const page = await fetch('/').then((r) => (r.ok ? r.text() : null), () => null);
  return page !== null && !page.includes(new URL(ours).pathname);
}

// ---- Files --------------------------------------------------------------------

let picks = 0;
/** Another page, or this one after a reload, may pick others with the same names. */
const mine = crypto.getRandomValues(new Uint32Array(2)).join('');

/** Paths for the program to files that stay where they are. */
async function pathsOf(files: Picked[]): Promise<string[]> {
  const it = await here();
  const paths: string[] = [];
  for (const together of apart(files)) {
    const at = `picked/${mine}-${++picks}`;
    await it.add(together, at);
    for (const name of tops(together)) paths.push(`/${at}/${name}`);
  }
  return paths;
}

const asPicked = (files: Iterable<File>) =>
  [...files].map((file) => ({ path: file.webkitRelativePath || file.name, file }));

/** Held on to while it's open: the browser may drop it with what's picked. */
let picker: HTMLInputElement;

function pickFiles(directory: boolean): Promise<string[] | null> {
  return new Promise((resolve, reject) => {
    const input = (picker = document.createElement('input'));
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
    const all = dropped(e.dataTransfer);
    // A large folder takes a while.
    cb({ type: 'reading', position: at });
    let failed = 0;
    const files = await all.catch(() => ((failed = 1), []));
    const said = await pathsOf(files).then((paths) => ({ paths }), (e: Error) => ({ paths: [], error: e.message }));
    cb({ type: 'drop', position: at, failed, ...said });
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
  // It couldn't be kept (sw.js).
  const failed = params.get('share') === 'failed' ? 1 : 0;
  if (params.has('share')) history.replaceState(null, '', location.pathname + location.hash);
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const asked = indexedDB.open('fileshare-share', 1);
    asked.onupgradeneeded = () => asked.result.createObjectStore('batches', { autoIncrement: true });
    asked.onsuccess = () => resolve(asked.result);
    asked.onerror = () => reject(asked.error);
  });
  const ask = <T>(what: (all: IDBObjectStore) => IDBRequest<T>) =>
    new Promise<T>((resolve, reject) => {
      const change = db.transaction('batches', 'readwrite');
      const asked = what(change.objectStore('batches'));
      change.oncomplete = () => resolve(asked.result);
      change.onerror = () => reject(change.error);
    });
  try {
    const keys = await ask((all) => all.getAllKeys());
    const batches: { files: { name: string; blob: Blob }[] }[] = await ask((all) => all.getAll());
    const files = batches.flatMap((b) => b.files).map(({ name, blob }) => ({ path: name, file: new File([blob], name) }));
    const paths = await pathsOf(files);
    // Not before: FileShare may not run here.
    for (const key of keys) await ask((all) => all.delete(key));
    return files.length + failed > 0 ? [{ paths, to: null, failed }] : [];
  } finally {
    db.close();
  }
}

/** What came in and isn't handed over yet, and what needs no room any more. */
async function receivedBefore(it: Running) {
  const make = async () => {
    // In this order: what's there is still to be listed otherwise.
    const there = await thereNow();
    await tidy(there, await list(it), whole);
  };
  await catchUp(it);
  await make();
  setInterval(() => void make().catch(() => {}), 5 * 60_000);
}

const list = async (it: Running) => (await it.call('list_transfers', {})) as TransferSummary[];
/** Lists and events only have the first of its files. */
async function whole(t: TransferSummary): Promise<TransferSummary> {
  const most = 5000;
  const files = [...t.files];
  for (let last = most; last === most; ) {
    const more = await call<FileSummary[]>('transfer_files', { id: t.id, from: files.length, most });
    for (const f of more) files.push(f);
    last = more.length;
  }
  return { ...t, files };
}

/** Nothing was heard of what happened until now. */
async function catchUp(it: Running) {
  const all = await list(it);
  busy.clear();
  all.forEach(note);
  for (const t of all) await give(t);
}

/** Hand it over, if there's something to. */
const give = (t: TransferSummary) =>
  handOver(t, whole).catch((e) =>
    emit('event', {
      type: 'warning',
      id: t.id,
      peer: null,
      message: `${typeof e === 'string' ? e : `Couldn't save it: ${(e as Error).message}`}. Press "Save" to try again.`,
    }),
  );

// ---- Events -------------------------------------------------------------------

/** Transfers that stop if the page is closed now. */
const busy = new Set<string>();
window.addEventListener('beforeunload', (e) => busy.size + handing.size > 0 && e.preventDefault());

function note({ id, status }: TransferSummary) {
  // What's offered is only here as long as the page is.
  if (status.state === 'active' || status.state === 'offered') busy.add(id);
  else busy.delete(id);
}

function heard(event: BackendEvent) {
  if (event.type === 'transfer_updated') {
    note(event.transfer);
    void give(event.transfer);
  }
  if (event.type === 'transfer_removed') busy.delete(event.id);
  if (event.type === 'missed') void running?.then(catchUp).catch(() => {});
  // There's something to lose now.
  if (event.type === 'session_up') void navigator.storage.persist();
  emit('event', event);
}

/** iPhones have none until the page is on the Home Screen. */
const mayNotify = (): MayNotify =>
  'Notification' in window ? ({ granted: 'yes', denied: 'no', default: 'ask' } as const)[Notification.permission] : 'no';

async function notify({ id, title, body }: { id: string; title: string; body: string }) {
  if (mayNotify() !== 'yes') return;
  // Phones only show those of a service worker.
  const worker = await navigator.serviceWorker?.getRegistration();
  // Without words it's one that's settled.
  if (!title) for (const old of (await worker?.getNotifications({ tag: id })) ?? []) old.close();
  else if (document.hasFocus()) return;
  else if (worker) await worker.showNotification(title, { body, tag: id, icon: '/icon-192.png' });
  else new Notification(title, { body, tag: id }).onclick = () => (window.focus(), emit('offer', id));
}
navigator.serviceWorker?.addEventListener('message', ({ data, ports }) => {
  // It's shown where FileShare runs.
  if (connection === 'elsewhere' || connection === 'asleep') return;
  ports[0]?.postMessage(null);
  emit('offer', data);
});

/** Links to this page with a code or an offer. */
function takeLink(): string[] {
  const url = new URL(location.href);
  const offer = url.hash.match(/^#offer=(\w+)$/)?.[1];
  const link = offer ? `fileshare://offer/${offer}` : codeLink(url);
  // It stays in the address for the browser that this is opened in next.
  if (typeof connection === 'object') return [];
  if (link) history.replaceState(null, '', location.pathname);
  return link ? [link] : [];
}

// Unlike the app, a page can be zoomed.
document.body.style.touchAction = 'manipulation';

const never = async () => () => {};

export const host: Host = {
  call,
  isMobile: matchMedia('(pointer: coarse)').matches,
  startAtLogin: async () => null,
  canPickFolder: 'webkitdirectory' in HTMLInputElement.prototype,
  pickFilesOrFolders: pickFiles,
  pickDestinationFolder: async () => null,
  openPath: async (id, path) => saveFile(await call('received_path', { id, path })),
  save: (t) => save(t, whole),
  freeSpace: async () => {
    const { quota, usage } = (await navigator.storage?.estimate?.()) ?? {};
    return quota === undefined || usage === undefined ? null : quota - usage;
  },
  revealPath: async () => {},
  restart: async () => (connection === 'elsewhere' ? useHere() : location.reload()),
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
  mayNotify: async () => mayNotify(),
  askToNotify: async () => (await Notification.requestPermission(), mayNotify()),
};
