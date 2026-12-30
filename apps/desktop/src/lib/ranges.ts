// Sets of numbers, as in the engine: files by their place in the list, or bytes.
import type { Ranges } from './types';

type Range = Ranges[number];

export const without = (all: Ranges, [from, to]: Range): Ranges =>
  all
    .flatMap(([a, b]): Ranges => (from < to ? [[a, Math.min(b, from)], [Math.max(a, to), b]] : [[a, b]]))
    .filter(([a, b]) => a < b);

export function including(all: Ranges, range: Range): Ranges {
  const out: Ranges = [];
  for (const [from, to] of [...without(all, range), range].sort((a, b) => a[0] - b[0])) {
    const last = out[out.length - 1];
    if (last?.[1] === from) last[1] = to;
    else if (from < to) out.push([from, to]);
  }
  return out;
}

/** How many there are, in a range or altogether. */
export const count = (all: Ranges, [from, to]: Range = [0, Infinity]): number =>
  all.reduce((sum, [a, b]) => sum + Math.max(0, Math.min(b, to) - Math.max(a, from)), 0);
