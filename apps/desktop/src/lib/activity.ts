// Numbers and drawing for the activity monitor.

import type { ActivitySample } from './types';

export type Series = keyof ActivitySample;

export interface Stats {
  /** The last full second. */
  now: number;
  avg: number;
  peak: number;
}

export function stats(samples: ActivitySample[], key: Series): Stats {
  if (samples.length === 0) return { now: 0, avg: 0, peak: 0 };
  let sum = 0;
  let peak = 0;
  for (const s of samples) {
    sum += s[key];
    peak = Math.max(peak, s[key]);
  }
  return { now: samples[samples.length - 1][key], avg: sum / samples.length, peak };
}

/**
 * A round top for a chart's axis, at least `max` (1, 2 or 5 times a power
 * of ten), so the scale doesn't jump with every second.
 */
export function niceMax(max: number): number {
  if (!(max > 0)) return 1024;
  const pow = 10 ** Math.floor(Math.log10(max));
  for (const m of [1, 2, 5, 10]) {
    if (m * pow >= max) return m * pow;
  }
  return 10 * pow;
}

/**
 * SVG paths for one series: `line` along the top, `area` closed down to the
 * baseline. Points are spread evenly over `width`; `top` maps to y = 0.
 */
export function chartPaths(values: number[], width: number, height: number, top: number): { line: string; area: string } {
  if (values.length === 0) return { line: '', area: '' };
  const step = values.length > 1 ? width / (values.length - 1) : 0;
  const y = (v: number) => height - (Math.min(v, top) / top) * height;
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${y(v).toFixed(1)}`);
  const line = `M${pts.join('L')}`;
  const lastX = ((values.length - 1) * step).toFixed(1);
  const area = `${line}L${lastX},${height}L0,${height}Z`;
  return { line, area };
}
