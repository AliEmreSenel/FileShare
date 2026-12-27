import { expect, test } from 'vitest';
import { Turns } from './turns';

/** The browser's: the first in the queue has it. */
class Locks {
  queue: (() => void)[] = [];
  query = async () => {};
  request = async (_: string, how: LockOptions, use: (lock: object | null) => Promise<void>) => {
    if (how.ifAvailable && this.queue.length) return use(null);
    await new Promise<void>((has) => this.queue.push(has) === 1 && has());
    await use({});
    this.queue.shift();
    this.queue[0]?.();
  };
}

test('one tab has FileShare: the one it was wanted in last', async () => {
  const locks = new Locks();
  const runs = new Set<string>();
  const tab = async (name: string) => {
    const turns = new Turns(new BroadcastChannel('turns'), locks as never);
    const ask = async (): Promise<void> => {
      await turns.turn(() => {}, async () => void (runs.delete(name), setTimeout(ask)));
      runs.add(name);
      expect([...runs]).toEqual([name]);
    };
    void ask();
    await settle();
    return turns;
  };
  const settle = () => new Promise((resolve) => setTimeout(resolve, 50));
  await tab('a');
  const [b, c] = [await tab('b'), await tab('c')];
  expect([...runs]).toEqual(['a']);
  for (const [wanted, name] of [[c, 'c'], [b, 'b'], [c, 'c']] as const) {
    await wanted.here();
    await settle();
    expect([...runs]).toEqual([name]);
  }
});
