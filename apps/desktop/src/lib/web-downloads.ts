// Downloads in the web app survive a crash, a reload or a closed tab.
//
// Every verified chunk is written to its own file in the origin private
// file system (OPFS). A chunk file is committed atomically when it is
// closed, so whatever is on disk is a chunk that passed its hash check, and
// nothing large is ever held in memory. Next to the chunks we keep the
// signed offer; on the next start the transfer is restored (the offer is
// verified again) before we reconnect, so the sender just carries on with
// the chunks that are missing. A finished file is handed to the browser as
// a Blob made of the chunk files, which the browser streams from disk.
//
// Browsers without OPFS writes fall back to keeping the download in memory.

const ROOT = 'fileshare-downloads';
/** How long finished chunk files stay around for the browser to copy them. */
const KEEP_FINISHED_MS = 30 * 60_000;

interface Signed {
  bytes: Uint8Array;
  sig: Uint8Array;
}

interface Saved {
  peer: string;
  signed: { bytes: string; sig: string };
  accepted: number[];
  chunkSize: number;
  sizes: number[];
  finished: number[];
  failed: [number, string][];
  createdAt: number;
  endedAt?: number;
}

export interface Sink {
  open(fi: number, entry: unknown): Promise<void>;
  writeChunk(fi: number, ci: number, offset: bigint, data: Uint8Array): Promise<void>;
  finishFile(fi: number, entry: { path: string; size: bigint; mime?: string | null }): Promise<unknown>;
  abortFile(fi: number, entry?: unknown): Promise<void>;
}

export interface Restorable {
  restoreReceiver(
    saved: {
      peer: string;
      signed: Signed;
      accepted: number[];
      done: Record<number, boolean[]>;
      finished: number[];
      failed: [number, string][];
      createdAt: number;
    },
    sink: Sink
  ): Promise<string>;
}

type Deliver = (path: string, blob: Blob) => void;

let rootDir: Promise<FileSystemDirectoryHandle | null> | null = null;

function root(): Promise<FileSystemDirectoryHandle | null> {
  rootDir ??= (async () => {
    try {
      if (!navigator.storage?.getDirectory) return null;
      if (typeof FileSystemFileHandle === 'undefined' || !('createWritable' in FileSystemFileHandle.prototype)) {
        return null;
      }
      const opfs = await navigator.storage.getDirectory();
      return await opfs.getDirectoryHandle(ROOT, { create: true });
    } catch {
      return null;
    }
  })();
  return rootDir;
}

/** Ask the browser not to evict our data (device key, contacts, downloads). */
export function keepStorage() {
  navigator.storage?.persisted?.()
    .then((yes) => (yes ? true : navigator.storage.persist?.()))
    .catch(() => {});
}

const b64 = (bytes: Uint8Array) => {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function writeFile(dir: FileSystemDirectoryHandle, name: string, data: Blob | Uint8Array | string) {
  const handle = await dir.getFileHandle(name, { create: true });
  const w = await handle.createWritable();
  await w.write(data as FileSystemWriteChunkType);
  await w.close();
}

async function readJson<T>(dir: FileSystemDirectoryHandle, name: string): Promise<T | null> {
  try {
    return JSON.parse(await (await (await dir.getFileHandle(name)).getFile()).text()) as T;
  } catch {
    return null;
  }
}

function sink(dir: FileSystemDirectoryHandle, chunkSize: number, deliver: Deliver): Sink {
  const fileDirs = new Map<number, Promise<FileSystemDirectoryHandle>>();
  const fileDir = (fi: number) => {
    let d = fileDirs.get(fi);
    if (!d) {
      d = dir.getDirectoryHandle(String(fi), { create: true });
      fileDirs.set(fi, d);
    }
    return d;
  };
  return {
    async open(fi) {
      await fileDir(fi);
    },
    async writeChunk(fi, ci, _offset, data) {
      await writeFile(await fileDir(fi), String(ci), data);
    },
    async finishFile(fi, entry) {
      const d = await fileDir(fi);
      const n = Math.ceil(Number(entry.size) / chunkSize);
      const parts: File[] = [];
      for (let i = 0; i < n; i++) parts.push(await (await d.getFileHandle(String(i))).getFile());
      deliver(entry.path, new Blob(parts, { type: entry.mime ?? 'application/octet-stream' }));
      return { path: entry.path, size: Number(entry.size) };
    },
    async abortFile(fi) {
      fileDirs.delete(fi);
      await dir.removeEntry(String(fi), { recursive: true }).catch(() => {});
    },
  };
}

/** Which chunks of file `fi` are safely on disk. */
async function storedChunks(dir: FileSystemDirectoryHandle, fi: number, size: number, chunkSize: number) {
  const n = Math.ceil(size / chunkSize);
  const done = new Array<boolean>(n).fill(false);
  let d: FileSystemDirectoryHandle;
  try {
    d = await dir.getDirectoryHandle(String(fi));
  } catch {
    return done;
  }
  for await (const [name, handle] of (d as any).entries() as AsyncIterable<[string, FileSystemHandle]>) {
    const i = Number(name);
    if (!Number.isInteger(i) || i < 0 || i >= n || handle.kind !== 'file') continue;
    const want = i === n - 1 ? size - i * chunkSize : chunkSize;
    if ((await (handle as FileSystemFileHandle).getFile()).size === want) done[i] = true;
  }
  return done;
}

const saved = new Map<string, { dir: FileSystemDirectoryHandle; state: Saved; key: string }>();

/**
 * A sink for a download we are about to accept: on disk if the browser can,
 * else null (the caller keeps it in memory).
 */
export async function persistentSink(
  id: string,
  t: { peer: string; signed: Signed; manifest: { chunkSize: number; files: { size: bigint }[] } },
  accepted: number[],
  deliver: Deliver
): Promise<Sink | null> {
  const r = await root();
  if (!r) return null;
  try {
    const dir = await r.getDirectoryHandle(id, { create: true });
    const state: Saved = {
      peer: t.peer,
      signed: { bytes: b64(t.signed.bytes), sig: b64(t.signed.sig) },
      accepted,
      chunkSize: t.manifest.chunkSize,
      sizes: t.manifest.files.map((f) => Number(f.size)),
      finished: [],
      failed: [],
      createdAt: Date.now(),
    };
    await writeFile(dir, 'state.json', JSON.stringify(state));
    saved.set(id, { dir, state, key: '' });
    keepStorage();
    return sink(dir, t.manifest.chunkSize, deliver);
  } catch {
    return null;
  }
}

/** Keep the saved state in step with the transfer; clean up when it ends. */
export function noteTransfer(t: {
  id: string;
  role: string;
  status: string;
  reason?: string | null;
  files: { index: number; complete: boolean; failed?: string | null }[];
}) {
  const s = saved.get(t.id);
  if (!s || t.role !== 'Receiver') return;
  const finished = t.files.filter((f) => f.complete).map((f) => f.index);
  const failed = t.files.filter((f) => f.failed).map((f) => [f.index, f.failed!] as [number, string]);
  const ended = ['Completed', 'Cancelled', 'Rejected', 'Failed'].includes(t.status);
  const key = JSON.stringify([finished, failed, t.status]);
  if (key === s.key) return;
  s.key = key;
  if (t.status === 'Cancelled' || t.status === 'Rejected') {
    saved.delete(t.id);
    void root().then((r) => r?.removeEntry(t.id, { recursive: true }).catch(() => {}));
    return;
  }
  s.state.finished = finished;
  s.state.failed = failed;
  if (ended) s.state.endedAt = Date.now();
  void writeFile(s.dir, 'state.json', JSON.stringify(s.state)).catch(() => {});
  if (ended) {
    saved.delete(t.id);
    setTimeout(() => void root().then((r) => r?.removeEntry(t.id, { recursive: true }).catch(() => {})), KEEP_FINISHED_MS);
  }
}

/**
 * Bring back downloads that were running when the page went away. Call
 * before connecting, so the sender's Resume finds them.
 */
export async function restoreDownloads(client: Restorable, deliver: Deliver): Promise<number> {
  const r = await root();
  if (!r) return 0;
  let restored = 0;
  const entries: [string, FileSystemHandle][] = [];
  for await (const e of (r as any).entries() as AsyncIterable<[string, FileSystemHandle]>) entries.push(e);
  for (const [id, handle] of entries) {
    if (handle.kind !== 'directory') continue;
    const dir = handle as FileSystemDirectoryHandle;
    const state = await readJson<Saved>(dir, 'state.json');
    const stale = !state || (state.endedAt && Date.now() - state.endedAt > KEEP_FINISHED_MS);
    if (stale) {
      await r.removeEntry(id, { recursive: true }).catch(() => {});
      continue;
    }
    if (state.endedAt) continue; // finished: the files may still be downloading
    try {
      const done: Record<number, boolean[]> = {};
      for (const fi of state.accepted) {
        if (!state.finished.includes(fi)) done[fi] = await storedChunks(dir, fi, state.sizes[fi], state.chunkSize);
      }
      saved.set(id, { dir, state, key: '' });
      await client.restoreReceiver(
        {
          peer: state.peer,
          signed: { bytes: unb64(state.signed.bytes), sig: unb64(state.signed.sig) },
          accepted: state.accepted,
          done,
          finished: state.finished,
          failed: state.failed,
          createdAt: state.createdAt,
        },
        sink(dir, state.chunkSize, deliver)
      );
      restored += 1;
    } catch {
      saved.delete(id);
      await r.removeEntry(id, { recursive: true }).catch(() => {});
    }
  }
  return restored;
}
