/** Placing people in a ring around the paper pile on the stage. */

/** More than this is hard to scan as a ring, however big the stage is. */
const MOST = 8;

/** One person: the picture, a name on two lines and the line under it. */
export const PERSON = { w: 112, h: 134 };
/** The paper pile with the send buttons. */
export const PILE = { w: 156, h: 170 };

export type Ring = { r: number; at: { x: number; y: number }[] };

/**
 * Where `count` people go on a stage of `w` by `h`, measured from its centre.
 * Null when they would touch each other or the pile: a drop on a person sends
 * right away, so nobody may cover anybody else.
 */
export function ring(count: number, w: number, h: number): Ring | null {
  if (count > MOST) return null;
  const r = Math.min((w - PERSON.w) / 2 - 10, (h - PERSON.h) / 2 - 5, 230);
  const apart = (dx: number, dy: number, bw: number, bh: number) => Math.abs(dx) >= bw || Math.abs(dy) >= bh;
  // A turned ring often fits where the preferred one doesn't.
  for (const turn of [0, 6, -6, 12, -12, 18, -18, 24, -24]) {
    const at = Array.from({ length: count }, (_, i) => {
      const a = ((i / count) * 360 - (count > 4 ? 90 : 38) + turn) * (Math.PI / 180);
      return { x: Math.cos(a) * r, y: Math.sin(a) * r };
    });
    const fits = at.every(
      (p, i) =>
        apart(p.x, p.y, (PERSON.w + PILE.w) / 2, (PERSON.h + PILE.h) / 2) &&
        at.slice(i + 1).every((q) => apart(p.x - q.x, p.y - q.y, PERSON.w, PERSON.h)),
    );
    if (fits) return { r, at };
  }
  return null;
}
