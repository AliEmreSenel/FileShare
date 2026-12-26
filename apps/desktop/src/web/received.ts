// What came in. It's first written to FileShare's own storage, and handed to
// the browser as one download once all of it is here: the file, or a .zip of
// them. The browser doesn't say whether it saved it (it may ask the user, who
// says no), nor when it's done copying. So FileShare's own copy stays for a
// while, and the user can save it again.
import type { TransferSummary } from '../lib/types';
import type { Saved, ToSave } from './received.worker';

const MINUTE = 60_000;
/** The browser has copied it by then. */
const COPIED_AFTER = 30 * MINUTE;
/** The user may still notice that it isn't there. */
const NOTICED_AFTER = 7 * 24 * 60 * MINUTE;

const DOWNLOADS = '/downloads';
const KEPT = 'fileshare.received';

/** Until when each is kept, by what's kept: its folder, or its file. */
const kept: Record<string, number> = (() => {
  try {
    return JSON.parse(localStorage.getItem(KEPT) ?? '{}');
  } catch {
    return {};
  }
})();
function keep(paths: string[], until: number | null) {
  for (const path of paths) {
    if (until === null) delete kept[path];
    else kept[path] = until;
  }
  try {
    localStorage.setItem(KEPT, JSON.stringify(kept));
  } catch {
    // There's no room, or it's forbidden. It's known as long as the page is
    // open, and handed over again after that.
  }
}

let worker: Worker | null = null;
let last = 0;
const asked = new Map<number, (said: Saved) => void>();
function make(paths: string[]): Promise<Saved> {
  if (!worker) {
    worker = new Worker(new URL('./received.worker.ts', import.meta.url), { type: 'module' });
    const answer = (said: Saved) => {
      asked.get(said.id)?.(said);
      asked.delete(said.id);
    };
    worker.onmessage = ({ data }) => answer(data);
    worker.onerror = ({ message }) => {
      worker = null;
      for (const id of [...asked.keys()]) answer({ id, save: null, failed: message || 'it could not be read' });
    };
  }
  const id = ++last;
  return new Promise((resolve) => {
    asked.set(id, resolve);
    worker!.postMessage({ id, paths } satisfies ToSave);
  });
}

/** Give these to the browser as one download. False if they're gone. */
async function download(paths: string[], name: string): Promise<boolean> {
  const { save, failed } = await make(paths);
  if (failed) throw `Couldn't save it: ${failed}`;
  if (!save) return false;
  const link = document.createElement('a');
  link.href = URL.createObjectURL(save.file);
  link.download = save.name ?? name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), MINUTE);
  return true;
}

/** Where all that came with it is. */
function pathsOf(t: TransferSummary): string[] {
  if (t.dest_dir && t.dest_dir !== DOWNLOADS) return [t.dest_dir];
  // From before each had a folder.
  return t.files.flatMap((f) => (f.complete && f.destination ? [f.destination] : []));
}

const GONE = 'FileShare no longer has it. Look in your downloads.';
const over = ({ status }: TransferSummary) => typeof status === 'object' || status === 'Completed';

/** Those being handed over: they're lost if the page is closed now. */
export const handing = new Set<string>();

/** Hand it over, if it's here and that wasn't done yet. */
export async function handOver(t: TransferSummary) {
  if (t.role !== 'Receiver') return;
  const paths = pathsOf(t);
  const done = paths.some((p) => p in kept);
  if (!over(t)) {
    // They try again: there's more to come.
    if (done) keep(paths, null);
    return;
  }
  if (done || handing.has(t.id)) return;
  handing.add(t.id);
  try {
    if (await download(paths, nameOf(t))) keep(paths, Date.now() + NOTICED_AFTER);
  } catch (e) {
    console.error('FileShare:', e);
  } finally {
    handing.delete(t.id);
  }
}

const nameOf = (t: TransferSummary) => `Files from ${t.peer_name || 'FileShare'}.zip`;

/** The user asks for it, so the browser does it. */
export async function save(t: TransferSummary) {
  const paths = pathsOf(t);
  if (!(await download(paths, nameOf(t)))) throw GONE;
  // Not if there's more to come.
  if (over(t)) keep(paths, Date.now() + COPIED_AFTER);
}

/** One file of it. */
export async function saveFile(path: string) {
  if (!(await download([path], ''))) throw GONE;
}

async function folderAt(path: string) {
  let folder = await (await navigator.storage.getDirectory()).getDirectoryHandle('fileshare');
  for (const part of path.split('/').filter(Boolean)) folder = await folder.getDirectoryHandle(part);
  return folder;
}

const isMissing = (e: unknown) => (e as Error).name === 'NotFoundError';

async function inside(path: string): Promise<string[]> {
  const there: string[] = [];
  try {
    for await (const name of (await folderAt(path)).keys()) there.push(`${path}/${name}`);
  } catch (e) {
    if (!isMissing(e)) throw e;
  }
  return there;
}

async function remove(path: string) {
  const at = path.lastIndexOf('/');
  await (await folderAt(path.slice(0, at))).removeEntry(path.slice(at + 1), { recursive: true });
}

/** What transfers have that aren't listed: the identity they're with may not
 * run, or not yet. */
async function unlisted(all: TransferSummary[]): Promise<string[]> {
  const ids = new Set(all.map((t) => t.id));
  const states = ['/state', ...(await inside('/state/identities')).map((at) => `${at}/state`)];
  const paths: string[] = [];
  for (const state of states) {
    for (const at of await inside(`${state}/transfers`)) {
      if (ids.has(at.slice(at.lastIndexOf('/') + 1))) continue;
      const record = await (await (await folderAt(at)).getFileHandle('record.json')).getFile();
      const { removed, dest_dir, finished } = JSON.parse(await record.text());
      if (!removed) paths.push(...[dest_dir, ...finished].filter(Boolean));
    }
  }
  return paths;
}

/** Make room: of what the browser has by now, and of what's no longer in the
 * list. `all` are listed. */
export async function tidy(there: string[], all: TransferSummary[]) {
  const listed = new Set(all.flatMap((t) => [t.dest_dir, ...t.files.map((f) => f.destination)]));
  if (there.some((path) => !listed.has(path) && !(path in kept))) {
    // If one can't be read, any of these could be its.
    (await unlisted(all).catch(() => there)).forEach((path) => listed.add(path));
  }
  for (const path of new Set([...there, ...Object.keys(kept)])) {
    // It may have been handed over just before it was taken off the list.
    if (!listed.has(path) && path in kept) keep([path], Math.min(kept[path], Date.now() + COPIED_AFTER));
    const wanted = path in kept ? kept[path] > Date.now() : listed.has(path);
    if (wanted) continue;
    const gone = await remove(path).then(() => true, isMissing);
    // Those of a transfer stay noted: they aren't handed over again.
    if (gone && !listed.has(path)) keep([path], null);
  }
}

/** What's in FileShare's storage now. */
export const thereNow = () => inside(DOWNLOADS).catch(() => []);
