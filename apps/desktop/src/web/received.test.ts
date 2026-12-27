import { beforeEach, expect, test, vi } from 'vitest';
import type { TransferSummary } from '../lib/types';
import type { ToSave } from './received.worker';

/** What's in FileShare's storage, by path. */
let stored: Set<string>;
/** Each transfer's note, by its path. */
let records: Map<string, string>;
/** What the browser was given, by name. */
let given: string[];
let notes: Map<string, string>;
let full: boolean;

const folder = (at: string): unknown => ({
  getDirectoryHandle: async (name: string) => folder(name === 'fileshare' ? '' : `${at}/${name}`),
  removeEntry: async (name: string) => {
    const gone = [...stored].filter((path) => `${path}/`.startsWith(`${at}/${name}/`));
    if (gone.length === 0) throw Object.assign(new Error(), { name: 'NotFoundError' });
    gone.forEach((path) => stored.delete(path));
  },
  getFileHandle: async (name: string) => ({ getFile: async () => ({ text: async () => records.get(at) }), name }),
  keys: async function* () {
    const all = [...stored, ...records.keys()].filter((path) => path.startsWith(`${at}/`));
    yield* new Set(all.map((path) => path.slice(at.length + 1).split('/')[0]));
  },
});

class Worker {
  onmessage!: (e: { data: unknown }) => void;
  postMessage({ id, paths }: ToSave) {
    const there = paths.filter((p) => stored.has(p));
    const save = there.length ? { file: { is: there }, name: null } : null;
    queueMicrotask(() => this.onmessage({ data: { id, save } }));
  }
}

/** The page is opened (again). */
async function open() {
  vi.resetModules();
  return import('./received');
}

beforeEach(() => {
  vi.useFakeTimers({ now: Date.UTC(2026, 11, 26) });
  [stored, records, given, notes, full] = [new Set(), new Map(), [], new Map(), false];
  const link = () => ({ href: '', download: '', click: () => given.push(link.last!) });
  link.last = '' as string | undefined;
  vi.stubGlobal('Worker', Worker);
  vi.stubGlobal('navigator', { storage: { getDirectory: async () => folder('') } });
  vi.stubGlobal('document', { createElement: link });
  vi.stubGlobal('URL', class extends URL {
    static createObjectURL = (file: unknown) => (link.last = (file as { is: string[] }).is.join());
    static revokeObjectURL = () => {};
  });
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => notes.get(key) ?? null,
    setItem: (key: string, value: string) => {
      if (full) throw new Error('QuotaExceededError');
      notes.set(key, value);
    },
    removeItem: (key: string) => notes.delete(key),
  });
});

const came = (id: string, more: Partial<TransferSummary> = {}) => {
  stored.add(`/downloads/${id}`);
  const dest_dir = `/downloads/${id}`;
  return { id, role: 'Receiver', status: 'Completed', dest_dir, files: files(1), ...more } as unknown as TransferSummary;
};
const files = (n: number, missing = 0) =>
  Array.from({ length: n + missing }, (_, i) => ({ complete: i < n })) as TransferSummary['files'];
const hour = 3_600_000;

test('each is handed over once, also when the page is opened again', async () => {
  const [a, b] = [came('a'), came('b', { status: 'Active' })];
  let page = await open();
  // It's told about over and over.
  await Promise.all([page.handOver(a), page.handOver(a), page.handOver(b)]);
  await page.handOver(a);
  expect(given).toEqual(['/downloads/a']);
  page = await open();
  await page.handOver(a);
  expect(given).toEqual(['/downloads/a']);
  // One that goes on after it was over is handed over with the rest, whether or
  // not that was heard. Nothing is if nothing else came.
  await page.handOver({ ...a, status: 'Active' });
  await page.handOver(a);
  expect(given).toEqual(['/downloads/a']);
  await page.handOver({ ...a, files: files(2) });
  expect(given).toEqual(['/downloads/a', '/downloads/a']);
});

test('what another tab handed over is not handed over again', async () => {
  const [a, b, c] = ['a', 'b', 'c'].map((id) => came(id));
  const [one, two] = [await open(), await open()];
  await one.handOver(a);
  await one.handOver(b);
  await two.handOver(a);
  await two.handOver(c);
  await one.handOver(c);
  expect(given).toEqual([a, b, c].map((t) => t.dest_dir));
  // Nor is it forgotten that the browser may still copy it.
  await two.tidy(await two.thereNow(), [a, c]);
  expect(stored.size).toBe(3);
});

test('what comes while it is handed over follows', async () => {
  const a = came('a', { status: { Failed: 'gone' } as never, files: files(1, 1) });
  const page = await open();
  const first = page.handOver(a);
  void page.handOver({ ...a, status: 'Active' });
  void page.handOver({ ...a, status: 'Completed', files: files(2) });
  await first;
  expect(given.length).toBe(2);
  expect(page.handing.size).toBe(0);
  await page.handOver({ ...a, status: 'Completed', files: files(2) });
  expect(given.length).toBe(2);
});

test('what version 0.2 noted counts', async () => {
  const [a, b] = [came('a'), came('b')];
  notes.set('fileshare.saved', JSON.stringify({ '/downloads/a': Date.now() - hour, '/downloads/b': Date.now() - hour }));
  const page = await open();
  await page.handOver(came('c'));
  for (const t of [a, b]) await page.handOver(t);
  expect(given).toEqual(['/downloads/c']);
  await page.handOver({ ...a, status: 'Active' });
  await page.handOver(a);
  expect(given).toEqual(['/downloads/c', '/downloads/a']);
});

test('a folder that version 0.2 wrote stays while its transfer is listed', async () => {
  const destination = '/downloads/Trip/1.jpg';
  const t = { ...came('a'), dest_dir: '/downloads', files: [{ complete: true, destination }] } as TransferSummary;
  stored = new Set([destination]);
  const page = await open();
  const after = async (time: number, ...listed: TransferSummary[]) => {
    vi.setSystemTime(Date.now() + time);
    await page.tidy(await page.thereNow(), listed);
    return stored.size;
  };
  expect(await after(0, { ...t, status: 'Active' })).toBe(1);
  await page.handOver(t);
  // It's taken off the list, and the browser may still copy it.
  expect(await after(0)).toBe(1);
  expect(await after(hour)).toBe(0);
});

test('without room for a note it is still handed over, and once while open', async () => {
  full = true;
  const a = came('a');
  const page = await open();
  await page.handOver(a);
  await page.handOver(a);
  expect(given).toEqual(['/downloads/a']);
  await page.tidy(await page.thereNow(), [a]);
  expect(stored.size).toBe(1);
});

test('it stays until the browser surely has it', async () => {
  const [a, b, c, d] = ['a', 'b', 'c', 'd'].map((id) => came(id));
  const page = await open();
  const after = async (time: number, ...listed: TransferSummary[]) => {
    vi.setSystemTime(Date.now() + time);
    await page.tidy(await page.thereNow(), listed);
    return [...stored].map((p) => p.at(-1)).join('');
  };
  for (const t of [a, b, c]) await page.handOver(t);
  await page.save(b);
  // c is taken off the list right away, and d was never handed over.
  expect(await after(0, a, b, d)).toBe('abcd');
  expect(await after(hour, a, b, d)).toBe('abd');
  // Nobody knows of those: a transfer that was removed when it wasn't open.
  stored.add('/downloads/x');
  expect(await after(0, a, b, d)).toBe('abd');
  // b was saved again, as it wasn't there the first time.
  await page.save(b);
  expect(await after(6 * 24 * hour, a, b, d)).toBe('abd');
  expect(await after(23 * hour, a, b, d)).toBe('bd');
  expect(await after(2 * hour, a, b, d)).toBe('d');
  // Not again, and the user is told.
  await page.handOver(a);
  expect(given.filter((g) => g === '/downloads/a').length).toBe(1);
  await expect(page.save(a)).rejects.toMatch('no longer has it');
  expect(await after(0)).toBe('');
  expect(JSON.parse(notes.get('fileshare.received')!)).toEqual({});
});

test('nothing goes that is being received again', async () => {
  const a = { ...came('a'), status: { Failed: { reason: 'gone' } } } as TransferSummary;
  const page = await open();
  await page.handOver(a);
  vi.setSystemTime(Date.now() + 8 * 24 * hour);
  await page.tidy(await page.thereNow(), [{ ...a, status: 'Active' }]);
  expect([...stored]).toEqual(['/downloads/a']);
  await page.tidy(await page.thereNow(), [a]);
  expect([...stored]).toEqual([]);
});

test('what an identity receives that does not run yet is left alone', async () => {
  const [a, b, c, gone] = ['a', 'b', 'c', 'gone'].map((id) => came(id));
  const page = await open();
  const left = async (...listed: TransferSummary[]) => {
    await page.tidy(await page.thereNow(), listed);
    return [...stored].map((p) => p.at(-1)).join('');
  };
  const note = (of: TransferSummary, removed = false) =>
    JSON.stringify({ removed, dest_dir: of.dest_dir, finished: [null] });
  records.set('/state/transfers/a', 'its own, and listed');
  records.set('/state/transfers/gone', note(gone, true));
  records.set('/state/identities/work/state/transfers/b', note(b));
  records.set('/state/identities/work/state/transfers/c', 'torn');
  // Any of them could be c's.
  expect(await left(a)).toBe('abce');
  records.set('/state/identities/work/state/transfers/c', note(c));
  expect(await left(a)).toBe('abc');
  records.delete('/state/identities/work/state/transfers/b');
  expect(await left(a)).toBe('ac');
});

test('all files of many are handed over and kept, though only the first are listed', async () => {
  const all = ['one', 'two', 'three'].map((name) => ({ complete: true, destination: `/downloads/${name}` }));
  all.forEach((f) => stored.add(f.destination));
  const t = { ...came('a'), dest_dir: '/downloads', files: all } as TransferSummary;
  stored.delete('/downloads/a');
  const some = { ...t, files: t.files.slice(0, 1), short: { files: 3, done: 3, failed: 0 } };
  const page = await open();
  const whole = async () => t;
  await page.tidy(await page.thereNow(), [some], whole);
  expect(stored.size).toBe(3);
  await page.handOver(some, whole);
  expect(given).toEqual(['/downloads/one,/downloads/two,/downloads/three']);
});

test("what couldn't be saved is said to be, until it is", async () => {
  const a = came('a');
  const page = await open();
  const { unsaved } = await import('../lib/via');
  let now: string[] = [];
  unsaved.subscribe((all) => (now = [...all]));
  const { postMessage } = Worker.prototype;
  Worker.prototype.postMessage = function ({ id }) {
    queueMicrotask(() => this.onmessage({ data: { id, save: null, failed: 'no room' } }));
  };
  await expect(page.handOver(a)).rejects.toMatch('no room');
  expect(now).toEqual(['a']);
  await expect(page.save(a)).rejects.toMatch('no room');
  Worker.prototype.postMessage = postMessage;
  await page.save(a);
  expect([given.length, now]).toEqual([1, []]);
});
