import { expect, test } from 'vitest';
import { again } from './live';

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
