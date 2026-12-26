import { afterEach, expect, test, vi } from 'vitest';
import { system, together } from './wasi';

afterEach(() => vi.unstubAllGlobals());

test('one clock for all threads, also for those that start after a sleep', () => {
  const all = together();
  /** What this worker's own clock says, in milliseconds. */
  const own = [5000, 0];
  const threads = own.map((_, i) => {
    const memory = new WebAssembly.Memory({ initial: 1, maximum: 1, shared: true });
    const { wasi_snapshot_preview1: calls } = system(memory, all, null as never, {}, () => {}, () => {});
    const ask = calls.clock_time_get as (clock: number, precision: bigint, at: number) => void;
    return () => {
      // The time of day doesn't matter: that goes on during a sleep.
      vi.stubGlobal('performance', { now: () => own[i], timeOrigin: i * 8 * 3_600_000 });
      ask(1, 0n, 8);
      return Number(new DataView(memory.buffer).getBigUint64(8, true) / 1_000_000n);
    };
  });
  const [one, two] = threads;
  const start = one();
  expect(two()).toBe(start);
  own[0] += 100;
  expect(one()).toBe(start + 100);
  own[1] += 100;
  expect(two()).toBe(start + 100);
  own[1] += 50;
  expect(two()).toBe(start + 150);
  // This one was a moment behind, but never goes back.
  own[0] += 20;
  expect(one()).toBe(start + 150);
  own[0] += 20;
  expect(one()).toBe(start + 170);
});
