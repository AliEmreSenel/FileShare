// Makes one file to save of what came in. It reads all of it for that, which
// the page and the program shouldn't wait for.
import { around, checksum, type Zipped } from './zip';

/** Files and folders, from the root of what the program sees. */
export interface ToSave {
  id: number;
  paths: string[];
  /** When some of the files were changed last, in seconds: the browser only
   * knows when they came. */
  changed: Record<string, number>;
}
export interface Saved {
  id: number;
  /** Null if nothing is there any more. A folder gives its name to all in it;
   * without a name it's several things. */
  save: { file: Blob; name: string | null } | null;
  failed?: string;
}

/** Where it is, what it's called from there on, and what it is. */
type Found = { at: string; path: string; file: File };

async function at(path: string): Promise<FileSystemHandle | null> {
  const parts = path.split('/').filter(Boolean);
  const name = parts.pop()!;
  try {
    let folder = await (await navigator.storage.getDirectory()).getDirectoryHandle('fileshare');
    for (const part of parts) folder = await folder.getDirectoryHandle(part);
    return await folder.getFileHandle(name).catch(() => folder.getDirectoryHandle(name));
  } catch {
    return null;
  }
}

async function all(handle: FileSystemHandle, at: string, path: string, found: Found[]) {
  if (handle.kind === 'file') {
    found.push({ at, path, file: await (handle as FileSystemFileHandle).getFile() });
    return;
  }
  for await (const [name, inside] of (handle as FileSystemDirectoryHandle).entries()) {
    // Those aren't all here yet.
    if (!name.startsWith('.fileshare-')) await all(inside, `${at}/${name}`, path ? `${path}/${name}` : name, found);
  }
}

async function sumOf(file: File) {
  const EACH = 8 << 20;
  let sum = 0;
  for (let from = 0; from < file.size; from += EACH) {
    sum = checksum(new Uint8Array(await file.slice(from, from + EACH).arrayBuffer()), sum);
  }
  return sum;
}

async function make(paths: string[], changed: ToSave['changed']): Promise<Saved['save']> {
  const found: Found[] = [];
  for (const path of paths) {
    const handle = await at(path);
    // What's in a folder of its own is named from there on.
    if (handle) await all(handle, path, handle.kind === 'file' ? handle.name : '', found);
  }
  if (found.length === 0) return null;
  if (found.length === 1) return { file: found[0].file, name: found[0].path.split('/').at(-1)! };
  found.sort((a, b) => (a.path < b.path ? -1 : 1));
  const files: Zipped[] = [];
  for (const { at, path, file } of found) {
    const time = at in changed ? changed[at] * 1000 : file.lastModified;
    files.push({ path, size: file.size, sum: await sumOf(file), changed: new Date(time) });
  }
  const { before, after } = around(files);
  const parts = found.flatMap(({ file }, i): BlobPart[] => [before[i], file]);
  const top = found[0].path.split('/')[0];
  const one = found.every((f) => f.path.startsWith(`${top}/`));
  return { file: new Blob([...parts, ...after], { type: 'application/zip' }), name: one ? `${top}.zip` : null };
}

self.onmessage = async ({ data: { id, paths, changed } }: MessageEvent<ToSave>) => {
  const said: Saved = await make(paths, changed).then(
    (save) => ({ id, save }),
    (e) => ({ id, save: null, failed: String(e) }),
  );
  (self as unknown as Worker).postMessage(said);
};
