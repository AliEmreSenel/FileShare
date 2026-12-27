// @ts-nocheck: there are no types for Node here, only for the page.
import { expect, test } from 'vitest';
import { again, slowed, Transfers } from './live';
import type { Hashing, TransferSummary } from './types';

type Told = { put: TransferSummary } | { removed: string; at: number } | 'missed';
type Answer = { all: TransferSummary[]; to: number } | { one: TransferSummary };

/** FileShare and a page. Events arrive in the order they were told; what the
 * page asked for whenever it does. */
class Both {
  private time = 0;
  private is = new Map<string, TransferSummary>();
  told: Told[] = [];
  answers: Answer[] = [];
  private asked: ((all: TransferSummary[]) => void)[] = [];
  /** It asks once more after the answer. */
  private more = false;
  page = new Transfers(
    () =>
      new Promise((answer) => {
        this.more = false;
        const all = [...this.is.values()].map((t) => this.as(t.id, t.status as string));
        this.answers.push({ all, to: this.asked.push(answer) - 1 });
      }),
  );

  private as(id: string, status: string) {
    return { id, status, as_of: ++this.time, created_at: 0 } as unknown as TransferSummary;
  }

  private load() {
    this.more = this.answers.some((a) => 'all' in a);
    void this.page.load();
  }

  /** What can arrive, and what else can happen. */
  can(): [string[], string[]] {
    const arrives = this.answers.map((_, i) => `answer ${i}`);
    if (this.told.length) arrives.push('event');
    const does = ['load'];
    for (const id of ['a', 'b']) {
      if (this.is.has(id)) does.push(`change ${id}`, `remove ${id}`, `ask ${id}`);
      else does.push(`offer ${id}`);
    }
    // Who's too slow loses the oldest.
    this.told.forEach((_, i) => does.push(`lose ${i + 1}`));
    return [arrives, does];
  }

  async do(what: string) {
    const [name, of] = what.split(' ');
    if (name === 'offer' || name === 'change') {
      const t = this.as(of, name === 'offer' ? 'new' : `${this.is.get(of)!.status}+`);
      this.is.set(of, t);
      this.told.push({ put: t });
    } else if (name === 'remove') {
      this.is.delete(of);
      this.told.push({ removed: of, at: ++this.time });
    } else if (name === 'ask') {
      this.answers.push({ one: this.as(of, this.is.get(of)!.status as string) });
    } else if (name === 'load') {
      this.load();
    } else if (name === 'lose') {
      this.told.splice(0, +of, 'missed');
    } else if (name === 'event') {
      const event = this.told.shift()!;
      if (event === 'missed') this.load();
      else if ('put' in event) this.page.put(event.put);
      else this.page.remove(event.removed, event.at);
    } else {
      const [answer] = this.answers.splice(+of, 1);
      if ('one' in answer) this.page.renew(answer.one);
      else this.asked[answer.to](answer.all);
      // The page goes on.
      for (let i = 0; i < 9; i++) await Promise.resolve();
    }
  }

  private words = (all: Iterable<TransferSummary>) => [...all].map((t) => `${t.id} ${t.status}`).sort();
  shows = () => this.words(this.page.all);
  should = () => this.words(this.is.values());
}

test('whatever overtakes what, the page ends up showing what there is', async () => {
  // Everything that can happen in so many steps; what's on its way arrives
  // before, between and after them.
  let ends = 0;
  const seen = new Set<string>();
  const walk = async (did: string[], steps: number) => {
    const both = new Both();
    for (const what of did) await both.do(what);
    const state = JSON.stringify([steps, both], (_, v) => (v instanceof Map ? [...v] : v));
    if (seen.has(state)) return;
    seen.add(state);
    const [arrives, does] = both.can();
    if (arrives.length === 0) {
      ends++;
      expect(both.shows(), did.join(', ')).toEqual(both.should());
    }
    for (const what of arrives) await walk([...did, what], steps);
    if (steps > 0) for (const what of does) await walk([...did, what], steps - 1);
  };
  await walk([], Number(process.env.STEPS ?? 5));
  console.log(`${seen.size} states, ${ends} at rest`);
  expect(ends).toBeGreaterThan(500);
}, 600_000);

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
