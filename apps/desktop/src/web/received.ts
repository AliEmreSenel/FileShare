// What came in. It's first written to FileShare's own storage, and handed to
// the browser as one download once all of it is here: the file, or a .zip of
// them. The browser doesn't say whether it saved it (it may ask the user, who
// says no), nor when it's done copying. So FileShare's own copy stays for a
// while, and the user can save it again.
import type { TransferSummary } from '../lib/types';
import { saving, unsaved } from '../lib/via';
import type { Saved, ToSave } from './received.worker';

const MINUTE = 60_000;
/** The browser has copied it by then. */
const COPIED_AFTER = 30 * MINUTE;
/** The user may still notice that it isn't there. */
const NOTICED_AFTER = 7 * 24 * 60 * MINUTE;

const DOWNLOADS = '/downloads';
const KEPT = 'fileshare.received';
/** Version 0.2: when each file was handed over. */
const SAVED = 'fileshare.saved';

/** That something was handed over. */
interface Note {
  /** When it needn't be kept any more. */
  until: number;
  /** How many files it was. */
  files: number;
}
/** By what's kept: its folder, or its file. */
type Notes = Record<string, Note>;

/** If there's no room to note it, or it's forbidden: it's known as long as the
 * page is open, and handed over again after that. */
let unwritten: Notes | null = null;

/** Read each time: another tab may have handed over something since. */
function kept(): Notes {
  if (unwritten) return unwritten;
  const all: Notes = {};
  const read = <T>(key: string): [string, T][] => Object.entries(JSON.parse(localStorage.getItem(key) ?? '{}'));
  try {
    // Nobody counted, and all there were have the same.
    for (const [path, at] of read<number>(SAVED)) all[path] = { until: at + NOTICED_AFTER, files: Infinity };
    for (const [path, it] of read<Note>(KEPT)) all[path] = { ...it, files: it.files ?? Infinity };
  } catch {
    // It can't be read, so nothing is known.
  }
  return all;
}
function keep(paths: string[], note: Note | null) {
  const all = kept();
  for (const path of paths) {
    if (note) all[path] = note;
    else delete all[path];
  }
  try {
    localStorage.setItem(KEPT, JSON.stringify(all));
    localStorage.removeItem(SAVED);
    unwritten = null;
  } catch {
    unwritten = all;
  }
}

let worker: Worker | null = null;
let last = 0;
const asked = new Map<number, (said: Saved) => void>();
function make(paths: string[], changed: ToSave['changed']): Promise<Saved> {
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
    worker!.postMessage({ id, paths, changed } satisfies ToSave);
  });
}

/** Give these to the browser as one download. False if they're gone. */
async function download(paths: string[], name = '', changed: ToSave['changed'] = {}): Promise<boolean> {
  const { save, failed } = await make(paths, changed);
  if (failed) throw `Couldn't save it: ${failed}`;
  if (!save) return false;
  const link = document.createElement('a');
  link.href = URL.createObjectURL(save.file);
  link.download = save.name ?? name;
  link.click();
  // It may ask the user first.
  setTimeout(() => URL.revokeObjectURL(link.href), COPIED_AFTER);
  return true;
}

/** One with all its files: of many, events and lists only have the first. */
type Whole = (t: TransferSummary) => Promise<TransferSummary>;
const asIs: Whole = async (t) => t;

const hasFolder = (t: TransferSummary) => !!t.dest_dir && t.dest_dir !== DOWNLOADS;

/** Where all that came with it is. */
function pathsOf(t: TransferSummary): string[] {
  if (hasFolder(t)) return [t.dest_dir!];
  // From before each had one.
  return t.files.flatMap((f) => (f.complete && f.destination ? [f.destination] : []));
}

const GONE = 'FileShare no longer has it. Look in your downloads.';
const over = ({ status }: TransferSummary) => typeof status === 'object' || status === 'Completed';

const complete = (t: TransferSummary) => t.parts?.done ?? t.short?.done ?? t.files.filter((f) => f.complete).length;

/** Give all that's here of it to the browser. False if it's gone. */
async function give(t: TransferSummary, whole: Whole): Promise<boolean> {
  // With a folder, all it lacks otherwise is when they were changed.
  const all = await whole(t).catch((e) => (hasFolder(t) ? t : Promise.reject(e)));
  const paths = pathsOf(all);
  const changed = all.files.flatMap((f) => (f.destination && f.mtime ? [[f.destination, f.mtime]] : []));
  const name = `Files from ${t.peer_name || 'FileShare'}.zip`;
  if (!(await download(paths, name, Object.fromEntries(changed)))) return false;
  // Not if there's more to come.
  if (over(t)) keep(paths, { until: Date.now() + NOTICED_AFTER, files: complete(t) });
  return true;
}

/** Whether there's more of it than what was handed over. */
function hasMore(t: TransferSummary): boolean {
  const notes = kept();
  const noted = Math.max(0, ...pathsOf(t).map((path) => notes[path]?.files ?? 0));
  // They try again, and nobody counted.
  if (!over(t) && noted === Infinity) keep(pathsOf(t), null);
  return over(t) && complete(t) > noted;
}

/** Those being handed over, as they are by now. They're lost if the page is
 * closed. */
export const handing = new Map<string, TransferSummary>();

/** Reading all of it for that can take minutes. `asked`: also what the browser
 * already has. */
async function hand(t: TransferSummary, asked: boolean, whole: Whole) {
  const show = () => saving.set(new Set(handing.keys()));
  const failed = (is: boolean) =>
    unsaved.update((all) => new Set([...all].filter((id) => id !== t.id).concat(is ? t.id : [])));
  let there = true;
  try {
    // What else came meanwhile may not be in it.
    for (let now = t; there && (asked || hasMore(now)); now = handing.get(t.id)!) {
      asked = false;
      handing.set(t.id, now);
      show();
      there = await give(now, whole);
      failed(false);
    }
  } catch (e) {
    failed(true);
    throw e;
  } finally {
    handing.delete(t.id);
    show();
  }
  return there;
}

/** Hand it over, if it's here and that wasn't done yet. */
export async function handOver(t: TransferSummary, whole = asIs) {
  if (t.role !== 'Receiver') return;
  if (handing.has(t.id)) return void handing.set(t.id, t);
  await hand(t, false, whole);
}

/** The user asks for it, so the browser does it. */
export async function save(t: TransferSummary, whole = asIs) {
  // It's on its way.
  if (handing.has(t.id)) return;
  if (!(await hand(t, true, whole))) throw GONE;
}

/** One file of it. */
export async function saveFile(path: string) {
  if (!(await download([path]))) throw GONE;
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
export async function tidy(there: string[], all: TransferSummary[], whole = asIs) {
  all = await Promise.all(all.map((t) => (hasFolder(t) ? t : whole(t))));
  const listed = new Set(all.flatMap((t) => [t.dest_dir, ...t.files.map((f) => f.destination)]));
  // With 0.2 folders lay next to each other here, and only files are listed.
  listed.forEach((path) => path && listed.add(path.split('/', 3).join('/')));
  // It may have been taken off the list while it's still read.
  for (const t of handing.values()) pathsOf(t).forEach((path) => listed.add(path));
  // Tried again after some of it was handed over: more is written to it.
  const goes = new Set(all.flatMap((t) => (over(t) ? [] : pathsOf(t))));
  const before = kept();
  if (there.some((path) => !listed.has(path) && !(path in before))) {
    // If one can't be read, any of these could be its.
    (await unlisted(all).catch(() => there)).forEach((path) => listed.add(path));
  }
  for (const path of new Set([...there, ...Object.keys(kept())])) {
    const note = kept()[path];
    const soon = Date.now() + COPIED_AFTER;
    // It may have been handed over just before it was taken off the list.
    if (!listed.has(path) && note?.until > soon) keep([path], { ...note, until: soon });
    const has = () => Object.keys(kept()).some((other) => other.startsWith(`${path}/`));
    const wanted = goes.has(path) || (note ? note.until > Date.now() : listed.has(path) || has());
    if (wanted) continue;
    const gone = await remove(path).then(() => true, isMissing);
    // Those of a transfer stay noted: they aren't handed over again.
    if (gone && !listed.has(path)) keep([path], null);
  }
}

/** What's in FileShare's storage now. */
export const thereNow = () => inside(DOWNLOADS).catch(() => []);
