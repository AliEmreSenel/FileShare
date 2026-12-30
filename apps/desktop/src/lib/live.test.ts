// @ts-nocheck: there are no types for Node here, only for the page.
import { expect, test } from 'vitest';
import { again, slowed, Transfers } from './live';
import type { TransferSummary } from './types';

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

test('progress counts only while files are on the move', () => {
  const page = new Transfers(async () => []);
  for (const state of ['active', 'completed']) {
    page.put({ id: state, status: { state }, as_of: 1, created_at: 0, bytes_done: 1 } as unknown as TransferSummary);
    page.progress(state, 5, 9);
  }
  expect(page.all.map((t) => [t.id, t.bytes_done])).toEqual([['completed', 1], ['active', 5]]);
});
