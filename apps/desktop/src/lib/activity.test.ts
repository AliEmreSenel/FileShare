import { describe, expect, it } from 'vitest';
import { chartPaths, niceMax, stats } from './activity';
import type { ActivitySample } from './types';

const s = (net_in: number): ActivitySample => ({ net_in, net_out: 0, disk_read: 0, disk_write: 0 });

describe('activity', () => {
  it('gives now, average and peak', () => {
    expect(stats([s(10), s(30), s(20)], 'net_in')).toEqual({ now: 20, avg: 20, peak: 30 });
    expect(stats([], 'net_in')).toEqual({ now: 0, avg: 0, peak: 0 });
  });

  it('rounds the axis up to 1, 2 or 5 times a power of ten', () => {
    expect(niceMax(0)).toBe(1024);
    expect(niceMax(7)).toBe(10);
    expect(niceMax(1500)).toBe(2000);
    expect(niceMax(4_200_000)).toBe(5_000_000);
    expect(niceMax(5_000_000)).toBe(5_000_000);
  });

  it('draws values left to right, top of the scale at the top', () => {
    const { line, area } = chartPaths([0, 50, 100], 200, 100, 100);
    expect(line).toBe('M0.0,100.0L100.0,50.0L200.0,0.0');
    expect(area).toBe(`${line}L200.0,100L0,100Z`);
    // Values over the top are clipped to it.
    expect(chartPaths([500], 10, 10, 100).line).toBe('M0.0,0.0');
    expect(chartPaths([], 10, 10, 1)).toEqual({ line: '', area: '' });
  });
});
