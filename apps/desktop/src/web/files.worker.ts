// The program's files, for all of its threads. They are in the browser's own
// storage for this site (OPFS), except for what the user picks to send: that's
// under /picked, and stays where it is.
//
// Threads wait for their answers, so nothing here may wait for a thread.
import { tree, type Folder, type Picked } from './picked';
import type { FileCall, FileRequest } from './wasi';

export interface FilesStart {
  memory: WebAssembly.Memory;
}

/** From the page, besides the program's requests. Answered with its number. */
export type PageRequest = { add: Picked[]; at: string; answer: number };

const OK = 0;
const BAD_FILE = 8;
const EXISTS = 20;
const INVALID = 28;
const IO = 29;
const IS_FOLDER = 31;
const NOT_THERE = 44;
const NO_SPACE = 51;
const NOT_FOLDER = 54;
const NOT_EMPTY = 55;
const READ_ONLY = 69;

const FOLDER = 3;
const FILE = 4;

class Failed extends Error {
  constructor(readonly code: number) {
    super(`error ${code}`);
  }
}

/** A file of ours. All who have it open share the browser's only handle. */
interface Stored {
  path: string;
  data: FileSystemSyncAccessHandle | null;
  users: number;
}

type Open =
  | { folder: string; listed?: [string, number][] }
  | { stored: Stored; at: number; append: boolean }
  | { picked: File; at: number }
  | { log: string };

let memory: WebAssembly.Memory;
let root: FileSystemDirectoryHandle;
/** Which file is about to take another's place, if one is. */
let moving: FileSystemSyncAccessHandle;
const picked: Folder = new Map();
const stored = new Map<string, Stored>();
const open = new Map<number, Open>([
  [0, { log: '' }],
  [1, { log: '' }],
  [2, { log: '' }],
  [3, { folder: '' }],
]);
let nextFile = 4;
const reader = new FileReaderSync();
const decoder = new TextDecoder();
const encoder = new TextEncoder();

// ---- One at a time ----------------------------------------------------------

type Job = () => void | Promise<void>;
const waiting: Job[] = [];
let busy = false;

/** In the order they come. Most are done at once. */
function run(job: Job) {
  if (busy) {
    waiting.push(job);
    return;
  }
  const going = job();
  if (going) {
    busy = true;
    void going.then(() => {
      busy = false;
      while (!busy && waiting.length) run(waiting.shift()!);
    });
  }
}

self.onmessage = ({ data }: MessageEvent<FilesStart | { port: MessagePort }>) => {
  if ('memory' in data) {
    memory = data.memory;
    run(async () => {
      try {
        const all = await navigator.storage.getDirectory();
        // Of the version before this one.
        await all.removeEntry('fileshare-downloads', { recursive: true }).catch(() => {});
        root = await all.getDirectoryHandle('fileshare', { create: true });
        // Not every browser that has files here can also write to them.
        moving = await dataOf(await root.getFileHandle('.moving', { create: true }));
        await finishMove();
        (self as unknown as Worker).postMessage(null);
      } catch (e) {
        (self as unknown as Worker).postMessage(`This browser can't keep files here: ${e}`);
      }
    });
    return;
  }
  const { port } = data;
  port.onmessage = ({ data }: MessageEvent<FileRequest | PageRequest>) =>
    run(() => {
      if ('call' in data) return serve(data);
      tree(picked, data.at, data.add);
      port.postMessage(data.answer);
    });
};

function serve({ call, args, answer }: FileRequest) {
  const done = (code: number) => {
    answer[1] = code;
    Atomics.store(answer, 0, 1);
    Atomics.notify(answer, 0);
  };
  try {
    const going = calls[call](...(args as never[]));
    if (!(going instanceof Promise)) return done(going);
    return going.then(done, (e) => done(failed(e)));
  } catch (e) {
    done(failed(e));
  }
}

function failed(e: unknown): number {
  const code = codeOf(e);
  if (code === IO) {
    try {
      moving.getSize();
    } catch (e) {
      // Safari's part that has the files may start anew. It knows none of those
      // that are open then.
      (self as unknown as Worker).postMessage(`The browser lost its files: ${e}`);
    }
  }
  return code;
}

function codeOf(e: unknown): number {
  if (e instanceof Failed) return e.code;
  const codes: Record<string, number> = {
    NotFoundError: NOT_THERE,
    TypeMismatchError: NOT_FOLDER,
    InvalidModificationError: NOT_EMPTY,
    QuotaExceededError: NO_SPACE,
    TypeError: INVALID,
  };
  const code = codes[(e as Error)?.name];
  if (!code) console.error('FileShare: storage failed', e);
  return code ?? IO;
}

// ---- Paths ------------------------------------------------------------------

/** Without `.`, `..` and slashes that say nothing: '' is the root. */
function clean(path: string): string {
  const parts: string[] = [];
  for (const part of path.split('/')) {
    if (part === '..') parts.pop();
    else if (part && part !== '.') parts.push(part);
  }
  return parts.join('/');
}

function split(path: string): [string, string] {
  const i = path.lastIndexOf('/');
  return i < 0 ? ['', path] : [path.slice(0, i), path.slice(i + 1)];
}

/** What the user picked under this path; null if it's one of ours. */
function pickedAt(path: string): Folder | File | null {
  if (path !== 'picked' && !path.startsWith('picked/')) return null;
  let at: Folder | File | undefined = picked;
  for (const part of path.split('/').slice(1)) {
    at = at instanceof Map ? at.get(part) : undefined;
  }
  if (!at) throw new Failed(NOT_THERE);
  return at;
}

/** Those that were needed lately: each step to one is a question to another
 * part of the browser. */
const folders = new Map<string, FileSystemDirectoryHandle>();

async function folder(path: string): Promise<FileSystemDirectoryHandle> {
  if (!path) return root;
  const known = folders.get(path);
  if (known) return known;
  const [parent, name] = split(path);
  return remember(path, await (await folder(parent)).getDirectoryHandle(name));
}

function remember(path: string, it: FileSystemDirectoryHandle) {
  if (folders.size > 1000) folders.clear();
  folders.set(path, it);
  return it;
}

/** It's another one now, or none, and so are those in it. */
function forget(path: string) {
  for (const known of folders.keys()) if (`${known}/`.startsWith(`${path}/`)) folders.delete(known);
}

/** The page may have deleted what was there. */
async function makeFolder(path: string) {
  const [parent, name] = split(path);
  forget(path);
  remember(path, await (await folder(parent)).getDirectoryHandle(name, { create: true }));
}

async function removeFolder(path: string, how?: { recursive: boolean }) {
  const [parent, name] = split(path);
  forget(path);
  await (await folder(parent)).removeEntry(name, how);
}

/** What's there: a file or a folder. */
async function find(path: string): Promise<FileSystemHandle> {
  if (!path) return root;
  const [parent, name] = split(path);
  const dir = await folder(parent);
  try {
    return await dir.getFileHandle(name);
  } catch (e) {
    if ((e as Error).name !== 'TypeMismatchError') throw e;
    return dir.getDirectoryHandle(name);
  }
}

/** A tab that was just closed may have its files open for a moment longer.
 * Browsers have different names for that. */
const IN_USE = ['NoModificationAllowedError', 'InvalidStateError'];
async function dataOf(handle: FileSystemFileHandle): Promise<FileSystemSyncAccessHandle> {
  for (let tries = 50; ; tries--) {
    try {
      return await handle.createSyncAccessHandle();
    } catch (e) {
      if (!IN_USE.includes((e as Error).name) || tries === 0) throw e;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

async function removeFile(path: string) {
  if (pickedAt(path)) throw new Failed(READ_ONLY);
  const [parent, name] = split(path);
  if ((await find(path)).kind !== 'file') throw new Failed(IS_FOLDER);
  // Those who still have it open find it gone.
  const file = stored.get(path);
  file?.data?.close();
  if (file) file.data = null;
  stored.delete(path);
  await (await folder(parent)).removeEntry(name);
}

type Movable = FileSystemFileHandle & {
  move(to: FileSystemDirectoryHandle, name: string): Promise<void>;
};

let noted = false;
function note(move: [string, string]) {
  noted = true;
  moving.truncate(0);
  moving.write(encoder.encode(JSON.stringify(move)), { at: 0 });
  moving.flush();
}

/** If this fails, it's tried again with the next move. */
function takeBack() {
  try {
    moving.truncate(0);
    moving.flush();
    noted = false;
  } catch (e) {
    console.error('FileShare:', e);
  }
}

/** What the last tab didn't get done. */
async function finishMove() {
  const last = new Uint8Array(moving.getSize());
  moving.read(last, { at: 0 });
  let move: [string, string] | null = null;
  try {
    move = JSON.parse(decoder.decode(last));
  } catch {
    // It wasn't noted to the end, so nothing was done yet.
  }
  if (move) await replace(...move);
  takeBack();
}

const ifThere = (e: unknown) => {
  if (codeOf(e) !== NOT_THERE) throw e;
  return null;
};

/** In steps, each of which can be the last, or fail: what was at `to` is kept
 * until `from` is there. */
async function replace(from: string, to: string) {
  const [parent, name] = split(to);
  const dir = await folder(parent);
  const aside = `.${name}.old`;
  const at = async (path: string) => (await find(path).catch(ifThere)) as Movable | null;
  const [it, old] = [await at(from), await at(to)];
  if (it && old) {
    await dir.removeEntry(aside).catch(ifThere);
    await old.move(dir, aside);
  }
  const last = await at(`${parent}/${aside}`);
  try {
    await it?.move(dir, name);
  } catch (e) {
    await last?.move(dir, name);
    throw e;
  }
  // If it stays, it's removed the next time.
  if (it || old) await dir.removeEntry(aside).catch(() => {});
  else await last?.move(dir, name);
}

async function moveFile(it: FileSystemHandle, from: string, to: string) {
  const handle = it as Movable;
  const [parent, name] = split(to);
  const dir = await folder(parent);
  const file = stored.get(from);
  file?.data?.close();
  const old = stored.get(to);
  old?.data?.close();
  if (old) old.data = null;
  stored.delete(to);
  try {
    await handle.move(dir, name);
    // An earlier one that failed isn't to be done any more.
    if (noted) takeBack();
  } catch {
    // Some browsers don't move a file onto another. If the tab is closed before
    // it's done, the rest is done at the next start.
    note([from, to]);
    try {
      await replace(from, to);
    } catch (e) {
      // By the next start, `from` may be something else.
      if (await find(to).then(() => true, () => false)) takeBack();
      // Who has it open goes on with it.
      if (file) file.data = await dataOf(it as FileSystemFileHandle).catch(() => null);
      throw e;
    }
    takeBack();
  }
  if (file) {
    stored.delete(from);
    file.path = to;
    file.data = await dataOf(await dir.getFileHandle(name));
    stored.set(to, file);
  }
}

// ---- What the program asks for ----------------------------------------------

const view = () => new DataView(memory.buffer);
const bytes = (at: number, length: number) => new Uint8Array(memory.buffer, at >>> 0, length >>> 0);
const text = (at: number, length: number) => decoder.decode(bytes(at, length).slice());

function get(fd: number): Open {
  const file = open.get(fd);
  if (!file) throw new Failed(BAD_FILE);
  return file;
}

/** The path the program means, from the folder `fd`. */
function named(fd: number, at: number, length: number): string {
  const from = get(fd);
  if (!('folder' in from)) throw new Failed(NOT_FOLDER);
  return clean(`${from.folder}/${text(at, length)}`);
}

function dataIn(file: Stored): FileSystemSyncAccessHandle {
  if (!file.data) throw new Failed(BAD_FILE);
  return file.data;
}

const sizeOf = (file: Open) =>
  'stored' in file ? dataIn(file.stored).getSize() : 'picked' in file ? file.picked.size : 0;

function tellAbout(at: number, kind: number, size: number, changed: number) {
  const v = view();
  bytes(at, 64).fill(0);
  at >>>= 0;
  v.setUint8(at + 16, kind);
  v.setBigUint64(at + 24, 1n, true);
  v.setBigUint64(at + 32, BigInt(size), true);
  for (const time of [40, 48, 56]) v.setBigUint64(at + time, BigInt(Math.floor(changed)) * 1_000_000n, true);
}

/** Memory that's shared can't be given to files. This is used over and over. */
let between = new Uint8Array(1 << 20);
function room(length: number) {
  if (between.length < length) between = new Uint8Array(length);
  return between.subarray(0, length);
}

function* pieces(at: number, count: number): Generator<[number, number]> {
  const v = view();
  for (let i = 0; i < count; i++) {
    const piece = (at >>> 0) + 8 * i;
    yield [v.getUint32(piece, true), v.getUint32(piece + 4, true)];
  }
}

const calls: Record<FileCall, (...args: never[]) => number | Promise<number>> = {
  fd_prestat_get: (fd: number, at: number) => {
    if (fd !== 3) return BAD_FILE;
    view().setUint32(at >>> 0, 0, true);
    view().setUint32((at >>> 0) + 4, 1, true);
    return OK;
  },
  fd_prestat_dir_name: (_fd: number, at: number) => {
    bytes(at, 1)[0] = '/'.charCodeAt(0);
    return OK;
  },
  fd_fdstat_get: (fd: number, at: number) => {
    const file = get(fd);
    const v = view();
    bytes(at, 24).fill(0);
    v.setUint8(at >>> 0, 'folder' in file ? FOLDER : 'log' in file ? 2 : FILE);
    if ('stored' in file && file.append) v.setUint16((at >>> 0) + 2, 1, true);
    v.setBigUint64((at >>> 0) + 8, ~0n, true);
    v.setBigUint64((at >>> 0) + 16, ~0n, true);
    return OK;
  },
  fd_close: (fd: number) => {
    const file = get(fd);
    open.delete(fd);
    if ('stored' in file && --file.stored.users === 0) {
      file.stored.data?.close();
      if (stored.get(file.stored.path) === file.stored) stored.delete(file.stored.path);
    }
    return OK;
  },
  fd_seek: (fd: number, by: bigint, from: number, now: number) => {
    const file = get(fd);
    if (!('at' in file)) return INVALID;
    const base = from === 0 ? 0 : from === 1 ? file.at : sizeOf(file);
    const to = base + Number(by);
    if (to < 0) return INVALID;
    file.at = to;
    view().setBigUint64(now >>> 0, BigInt(to), true);
    return OK;
  },
  fd_read: (fd: number, at: number, count: number, read: number) => {
    const file = get(fd);
    if (!('at' in file)) return 'folder' in file ? IS_FOLDER : BAD_FILE;
    let total = 0;
    for (const [to, length] of pieces(at, count)) {
      let part: Uint8Array;
      if ('stored' in file) {
        part = room(length);
        part = part.subarray(0, dataIn(file.stored).read(part, { at: file.at }));
      } else {
        part = new Uint8Array(reader.readAsArrayBuffer(file.picked.slice(file.at, file.at + length)));
      }
      bytes(to, part.length).set(part);
      file.at += part.length;
      total += part.length;
      if (part.length < length) break;
    }
    view().setUint32(read >>> 0, total, true);
    return OK;
  },
  fd_write: (fd: number, at: number, count: number, written: number) => {
    const file = get(fd);
    let total = 0;
    for (const [from, length] of pieces(at, count)) {
      if ('log' in file) {
        file.log += text(from, length);
      } else {
        if (!('stored' in file)) return READ_ONLY;
        const data = dataIn(file.stored);
        const part = room(length);
        part.set(bytes(from, length));
        if (file.append) file.at = data.getSize();
        if (data.write(part, { at: file.at }) !== length) return NO_SPACE;
        file.at += length;
      }
      total += length;
    }
    if ('log' in file) {
      const lines = file.log.split('\n');
      file.log = lines.pop()!;
      for (const line of lines) if (line) console.log(`FileShare: ${line}`);
    }
    view().setUint32(written >>> 0, total, true);
    return OK;
  },
  fd_sync: (fd: number) => {
    const file = get(fd);
    if ('stored' in file) dataIn(file.stored).flush();
    return OK;
  },
  fd_filestat_set_size: (fd: number, size: bigint) => {
    const file = get(fd);
    if (!('stored' in file)) return READ_ONLY;
    dataIn(file.stored).truncate(Number(size));
    return OK;
  },
  // The browser keeps its own times.
  fd_filestat_set_times: () => OK,
  fd_filestat_get: (fd: number, at: number) => {
    const file = get(fd);
    if ('folder' in file) tellAbout(at, FOLDER, 0, 0);
    else tellAbout(at, FILE, sizeOf(file), 'picked' in file ? file.picked.lastModified : Date.now());
    return OK;
  },
  fd_readdir: async (fd: number, at: number, length: number, cookie: bigint, used: number) => {
    const file = get(fd);
    if (!('folder' in file)) return NOT_FOLDER;
    if (cookie === 0n || !file.listed) {
      const all: [string, number][] = [];
      const p = pickedAt(file.folder);
      if (p instanceof Map) {
        for (const [name, what] of p) all.push([name, what instanceof Map ? FOLDER : FILE]);
      } else {
        const dir = (await folder(file.folder)) as FileSystemDirectoryHandle & {
          entries(): AsyncIterable<[string, FileSystemHandle]>;
        };
        for await (const [name, what] of dir.entries()) all.push([name, what.kind === 'file' ? FILE : FOLDER]);
      }
      file.listed = all;
    }
    let done = 0;
    for (let i = Number(cookie); i < file.listed.length && done < length; i++) {
      const [name, kind] = file.listed[i];
      const encoded = encoder.encode(name);
      const entry = new Uint8Array(24 + encoded.length);
      const v = new DataView(entry.buffer);
      v.setBigUint64(0, BigInt(i + 1), true);
      // With none, each is looked for.
      v.setBigUint64(8, 1n, true);
      v.setUint32(16, encoded.length, true);
      v.setUint8(20, kind);
      entry.set(encoded, 24);
      // One that doesn't fit is asked for again.
      const fits = entry.subarray(0, length - done);
      bytes(at + done, fits.length).set(fits);
      done += fits.length;
    }
    view().setUint32(used >>> 0, done, true);
    return OK;
  },
  path_open: async (
    fd: number,
    _follow: number,
    at: number,
    length: number,
    how: number,
    rights: bigint,
    _inherited: bigint,
    flags: number,
    result: number,
  ) => {
    const path = named(fd, at, length);
    const [create, asFolder, isNew, empty] = [how & 1, how & 2, how & 4, how & 8];
    const give = (file: Open) => {
      open.set(nextFile, file);
      view().setUint32(result >>> 0, nextFile++, true);
      return OK;
    };
    const p = pickedAt(path);
    if (p) {
      const WRITE = 1n << 6n;
      if (p instanceof Map) return give({ folder: path });
      if (asFolder) return NOT_FOLDER;
      return create || empty || rights & WRITE ? READ_ONLY : give({ picked: p, at: 0 });
    }
    let file = stored.get(path);
    if (file && isNew) return EXISTS;
    if (!file) {
      let handle: FileSystemHandle;
      try {
        handle = await find(path);
        if (isNew) return EXISTS;
      } catch (e) {
        if (!create || codeOf(e) !== NOT_THERE) throw e;
        const [parent, name] = split(path);
        handle = await (await folder(parent)).getFileHandle(name, { create: true });
      }
      if (handle.kind === 'directory') return create ? IS_FOLDER : give({ folder: path });
      if (asFolder) return NOT_FOLDER;
      const data = await dataOf(handle as FileSystemFileHandle);
      file = { path, data, users: 0 };
      stored.set(path, file);
    } else if (asFolder) {
      return NOT_FOLDER;
    }
    file.users++;
    if (empty) dataIn(file).truncate(0);
    return give({ stored: file, at: 0, append: (flags & 1) !== 0 });
  },
  path_filestat_get: async (fd: number, _follow: number, at: number, length: number, result: number) => {
    const path = named(fd, at, length);
    const p = pickedAt(path);
    if (p instanceof File) tellAbout(result, FILE, p.size, p.lastModified);
    else if (p) tellAbout(result, FOLDER, 0, 0);
    else {
      const handle = await find(path);
      if (handle.kind === 'directory') tellAbout(result, FOLDER, 0, 0);
      else {
        const file = await (handle as FileSystemFileHandle).getFile();
        const size = stored.get(path)?.data?.getSize() ?? file.size;
        tellAbout(result, FILE, size, file.lastModified);
      }
    }
    return OK;
  },
  path_create_directory: async (fd: number, at: number, length: number) => {
    const path = named(fd, at, length);
    if (path === 'picked' || path.startsWith('picked/')) return READ_ONLY;
    try {
      await find(path);
      return EXISTS;
    } catch (e) {
      if (codeOf(e) !== NOT_THERE) throw e;
    }
    await makeFolder(path);
    return OK;
  },
  path_remove_directory: async (fd: number, at: number, length: number) => {
    const path = named(fd, at, length);
    if ((await find(path)).kind !== 'directory') return NOT_FOLDER;
    await removeFolder(path);
    return OK;
  },
  path_unlink_file: async (fd: number, at: number, length: number) => {
    await removeFile(named(fd, at, length));
    return OK;
  },
  path_rename: async (fd: number, at: number, length: number, toFd: number, to: number, toLength: number) => {
    const [from, target] = [named(fd, at, length), named(toFd, to, toLength)];
    if (pickedAt(from)) return READ_ONLY;
    if (from === target) return OK;
    const what = await find(from);
    if (what.kind === 'file') {
      await moveFile(what, from, target);
      return OK;
    }
    // No browser moves folders.
    await makeFolder(target);
    const inside: [string, string][] = [[from, target]];
    for (let i = 0; i < inside.length; i++) {
      const [a, b] = inside[i];
      const dir = (await folder(a)) as FileSystemDirectoryHandle & {
        entries(): AsyncIterable<[string, FileSystemHandle]>;
      };
      const all: [string, FileSystemHandle][] = [];
      for await (const entry of dir.entries()) all.push(entry);
      for (const [name, what] of all) {
        if (what.kind === 'file') await moveFile(what, `${a}/${name}`, `${b}/${name}`);
        else {
          await makeFolder(`${b}/${name}`);
          inside.push([`${a}/${name}`, `${b}/${name}`]);
        }
      }
    }
    await removeFolder(from, { recursive: true });
    return OK;
  },
};
