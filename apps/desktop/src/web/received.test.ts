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
    if (!stored.delete(`${at}/${name}`)) throw Object.assign(new Error(), { name: 'NotFoundError' });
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
  });
});

const came = (id: string, more: Partial<TransferSummary> = {}) => {
  stored.add(`/downloads/${id}`);
  return { id, role: 'Receiver', status: 'Completed', dest_dir: `/downloads/${id}`, files: [], ...more } as unknown as TransferSummary;
};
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
  // One that goes on after it was over is handed over with the rest.
  await page.handOver({ ...a, status: 'Active' });
  await page.handOver(a);
  expect(given).toEqual(['/downloads/a', '/downloads/a']);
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
  expect(await after(hour, a, b, d)).toBe('ad');
  // Nobody knows of those: a transfer that was removed when it wasn't open.
  stored.add('/downloads/x');
  expect(await after(0, a, b, d)).toBe('ad');
  expect(await after(6 * 24 * hour, a, b, d)).toBe('ad');
  expect(await after(24 * hour, a, b, d)).toBe('d');
  // Not again, and the user is told.
  await page.handOver(a);
  expect(given.filter((g) => g === '/downloads/a').length).toBe(1);
  await expect(page.save(a)).rejects.toMatch('no longer has it');
  expect(await after(0)).toBe('');
  expect(JSON.parse(notes.get('fileshare.received')!)).toEqual({});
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
