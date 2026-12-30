import { expect, test } from 'vitest';
import { count, including, without } from './ranges';
import type { Ranges } from './types';

test('ranges are the same as the numbers in them', () => {
  const list = (all: Ranges) => all.flatMap(([a, b]) => Array.from({ length: b - a }, (_, i) => a + i));
  let all: Ranges = [];
  let is = new Set<number>();
  // The same each time, and all over the place.
  let seed = 7;
  const some = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
  for (let i = 0; i < 2000; i++) {
    const from = some(40);
    const range: [number, number] = [from, from + some(9)];
    const those = list([range]);
    if (some(2)) {
      all = including(all, range);
      those.forEach((n) => is.add(n));
    } else {
      all = without(all, range);
      is = new Set([...is].filter((n) => !those.includes(n)));
    }
    expect(list(all)).toEqual([...is].sort((a, b) => a - b));
    // As few as can be.
    all.forEach(([from, to], i) => expect(from < to && (i === 0 || all[i - 1][1] < from)).toBe(true));
    expect([count(all), count(all, [10, 20])]).toEqual([is.size, [...is].filter((n) => n >= 10 && n < 20).length]);
  }
});
