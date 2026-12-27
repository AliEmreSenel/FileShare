// @ts-nocheck: there are no types for Node here, only for the page.
import { expect, test } from 'vitest';
import { again, slowed, Transfers } from './live';
import type { Hashing, TransferSummary } from './types';

const t = (id: string, status: string, as_of: number) => ({ id, status, as_of, created_at: 0 }) as unknown as TransferSummary;

test('whatever overtakes what, the page ends up showing what there is', async () => {
  const answers: ((all: TransferSummary[]) => void)[] = [];
  const page = new Transfers(() => new Promise((answer) => answers.push(answer)));
  const shows = () => page.all.map((t) => `${t.id} ${t.status}`).sort();

  // An answer that events overtook.
  const loaded = page.load();
  page.put(t('a', 'done', 4));
  page.put(t('c', 'new', 5));
  page.remove('b', 6);
  answers[0]([t('a', 'new', 1), t('b', 'new', 2), t('d', 'new', 3)]);
  await loaded;
  expect(shows()).toEqual(['a done', 'c new', 'd new']);

  // One that overtook events: d was removed, and b offered again.
  const again = page.load();
  answers[1]([t('a', 'done', 9), t('b', 'again', 10), t('c', 'new', 11)]);
  await again;
  page.remove('d', 7);
  page.put(t('b', 'offered', 8));
  expect(shows()).toEqual(['a done', 'b again', 'c new']);

  // About one that's gone by now.
  page.remove('c', 12);
  page.renew(t('c', 'new', 11));
  expect(shows()).toEqual(['a done', 'b again']);
});

test('what is asked for while it runs is done once more', async () => {
  let is = 0;
  let shown = -1;
  const waiting: (() => void)[] = [];
  const load = again(async () => {
    const now = is;
    await new Promise<void>((go) => waiting.push(go));
    shown = now;
  });
  const calls = [load()];
  is = 1;
  calls.push(load());
  is = 2;
  calls.push(load());
  waiting.shift()!();
  await calls[0];
  await Promise.resolve();
  await Promise.resolve();
  expect([shown, waiting.length]).toEqual([0, 1]);
  waiting.shift()!();
  await Promise.all(calls);
  expect([shown, waiting.length]).toEqual([2, 0]);
});

test('a speed ends when nothing comes any more', () => {
  const at = (lastAtMs: number, bytesPerSec = 9) => ({ lastAtMs, bytesPerSec, lastBytes: 1 });
  const all = { old: at(1_000), now: at(7_000) };
  expect(slowed(all, 6_000)).toBe(all);
  expect(slowed(all, 8_000)).toEqual({ old: at(1_000, 0), now: at(7_000) });
});

test('how far reading its files is counts only while it does', async () => {
  const page = new Transfers(async () => []);
  const now = (bytes_done: number) => ({ bytes_done }) as Hashing;
  const put = (id: string, as_of: number, rest: object) =>
    page.put({ id, as_of, created_at: 0, ...rest } as unknown as TransferSummary);
  put('sends', 1, { preparing: now(0) });
  put('checks', 2, { checking_progress: now(0) });
  for (const id of ['sends', 'checks', 'gone']) page.hashing(id, now(5));
  const seen = () => Object.fromEntries(page.all.map((t) => [t.id, (t.preparing ?? t.checking_progress)?.bytes_done]));
  expect(seen()).toEqual({ sends: 5, checks: 5 });
  // This was on its way when that was over.
  put('sends', 3, { preparing: null });
  page.hashing('sends', now(6));
  expect(seen()).toEqual({ sends: undefined, checks: 5 });
});

test('all files stay known when an event only has the first', () => {
  const files = (n: number, complete: boolean) => Array.from({ length: n }, (_, index) => ({ index, complete }));
  const t = (as_of: number, more: object) => ({ id: 'a', as_of, created_at: 0, ...more }) as unknown as TransferSummary;
  const short = { files: 3, done: 1, failed: 0 };
  const page = new Transfers(async () => []);
  page.put(t(1, { files: files(1, false), short }));
  expect(page.get('a')!.files.length).toBe(1);
  page.renew(t(2, { files: files(3, false) }));
  page.put(t(3, { files: files(1, true), short }));
  expect(page.get('a')).toMatchObject({ files: files(3, false), short });
  page.renew(t(4, { files: files(3, true) }));
  expect(page.get('a')).toEqual(t(4, { files: files(3, true) }));
});
