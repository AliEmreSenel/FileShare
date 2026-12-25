import { describe, expect, it } from 'vitest';
import { ring } from './ring';

describe('ring', () => {
  it('seats up to eight in the default window, and never more', () => {
    for (let n = 0; n <= 8; n++) expect(ring(n, 523, 590)?.at).toHaveLength(n);
    expect(ring(9, 2000, 2000)).toBeNull();
  });

  it('gives up when people would touch each other or the pile', () => {
    expect(ring(8, 450, 510)).toBeNull();
    expect(ring(6, 450, 378)).toBeNull();
  });

  it('keeps everyone on the stage', () => {
    for (const { x, y } of ring(5, 523, 590)!.at) {
      expect(Math.abs(x) + 56).toBeLessThanOrEqual(523 / 2);
      expect(Math.abs(y) + 67).toBeLessThanOrEqual(590 / 2);
    }
  });
});
