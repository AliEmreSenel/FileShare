// Where the program starts, and where it hears from the page. This worker
// never waits long: it also has the program's WebSockets, and starts its
// threads.
import { system, together as agree } from './wasi';
import { encode, In, MEMORY, Out, sent, type Message, type ThreadStart } from './messages';
import type { FromThread } from './thread.worker';

export interface EngineStart {
  /** Where the program is. */
  program: string;
  /** Another way to the files, for the page. */
  files: MessagePort;
  /** What the program is told about where it runs. */
  around: { server: string; page: string; threads: number };
  env: Record<string, string>;
}

/** To the page, besides messages. */
export type FromEngine = Message | { crashed: string };

const page = self as unknown as {
  postMessage(m: FromEngine, transfer?: Transferable[]): void;
  onmessage: (e: MessageEvent<EngineStart | Message>) => void;
};

let hear: (kind: number, id: number, data: ArrayBuffer) => void;

page.onmessage = ({ data }) => {
  if ('program' in data) {
    start(data).catch((e) => page.postMessage({ crashed: String(e) }));
  } else {
    tell(data.kind, data.id, data.data);
  }
};

function tell(kind: number, id: number, data: ArrayBuffer) {
  try {
    hear(kind, id, data);
  } catch (e) {
    page.postMessage({ crashed: String(e) });
  }
}

async function start({ program, files, around, env }: EngineStart) {
  const memory = new WebAssembly.Memory(MEMORY);
  const together = agree();
  const module = await WebAssembly.compileStreaming(fetch(program));

  const store = new Worker(new URL('./files.worker.ts', import.meta.url), { type: 'module' });
  const ready = new Promise((resolve) => {
    // It can't go on without its files, at the start or later.
    store.onmessage = ({ data }) => (data === null ? resolve(null) : page.postMessage({ crashed: data }));
  });
  // It has no message if the script couldn't be loaded.
  store.onerror = (e) => page.postMessage({ crashed: e.message || "a part of it couldn't be loaded" });
  store.postMessage({ memory });
  store.postMessage({ port: files }, [files]);
  const filesPort = () => {
    const { port1, port2 } = new MessageChannel();
    store.postMessage({ port: port1 }, [port1]);
    return port2;
  };
  await ready;

  const idle: Worker[] = [];
  const spawn = (thread: number, start: number) => {
    let worker = idle.pop();
    if (!worker) {
      const files = filesPort();
      worker = new Worker(new URL('./thread.worker.ts', import.meta.url), { type: 'module' });
      const its = worker;
      worker.onmessage = ({ data }: MessageEvent<FromThread>) => {
        if ('kind' in data) route(data);
        else if ('spawn' in data) spawn(data.spawn, data.start);
        else if ('idle' in data) idle.push(its);
        else page.postMessage(data);
      };
      worker.onerror = store.onerror;
      worker.postMessage({ module, memory, together, files } satisfies ThreadStart, [files]);
    }
    worker.postMessage({ thread, start });
  };

  // Not while the program is still busy telling.
  const later = (m: Message) => queueMicrotask(() => route(m));
  const imports = system(memory, together, filesPort(), env, later, spawn);
  const { exports } = await WebAssembly.instantiate(module, imports);
  const room = exports.fileshare_room as (length: number) => number;
  const hears = exports.fileshare_hear as (kind: number, id: number, at: number, length: number) => void;
  hear = (kind, id, data) => {
    const at = room(data.byteLength) >>> 0;
    new Uint8Array(memory.buffer, at, data.byteLength).set(new Uint8Array(data));
    hears(kind, id, at, data.byteLength);
  };
  (exports._initialize as () => void)();
  hear(In.Start, 0, encode(JSON.stringify(around)));
}

const sockets = new Map<number, WebSocket>();

/** From the program: to one of its WebSockets, or to the page. */
function route(m: Message) {
  const socket = sockets.get(m.id);
  if (m.kind === Out.OpenSocket) open(m.id, new TextDecoder().decode(m.data));
  else if (!socket || m.kind < Out.OpenSocket) page.postMessage(m, [m.data]);
  else if (m.kind === Out.Close) {
    sockets.delete(m.id);
    socket.close();
  } else {
    const length = m.data.byteLength;
    socket.send(m.kind === Out.Text ? new TextDecoder().decode(m.data) : m.data);
    drained(m.id, socket, length);
  }
}

function open(id: number, url: string) {
  let socket: WebSocket;
  const closed = () => {
    if (sockets.delete(id)) tell(In.Closed, id, new ArrayBuffer(0));
  };
  try {
    socket = new WebSocket(url);
  } catch {
    tell(In.Closed, id, new ArrayBuffer(0));
    return;
  }
  sockets.set(id, socket);
  socket.binaryType = 'arraybuffer';
  socket.onopen = () => tell(In.Opened, id, new ArrayBuffer(1));
  socket.onclose = closed;
  socket.onerror = closed;
  socket.onmessage = ({ data }) => {
    if (!sockets.has(id)) return;
    if (typeof data === 'string') tell(In.Text, id, encode(data));
    else tell(In.Binary, id, data);
  };
}

/** Say that there's room for more once little of it is left to send: nothing
 * else tells when a WebSocket has sent something. */
function drained(id: number, socket: WebSocket, length: number) {
  if (socket.bufferedAmount <= 256 * 1024 || socket.readyState !== WebSocket.OPEN) tell(In.Sent, id, sent(length));
  else setTimeout(() => drained(id, socket, length), 4);
}
