/** Fill and text colour pairs. Each reads at 4.5:1 or better on both themes. */
const COLORS: [string, string][] = [
  ['#ff7a59', '#3a0d02'],
  ['#ffb61f', '#3d2700'],
  ['#2fc48a', '#03301d'],
  ['#35bfe0', '#032d38'],
  ['#8fa3ff', '#0d1a5c'],
  ['#b79bff', '#23105c'],
  ['#ff94c4', '#4a0a2a'],
  ['#c3d940', '#2b3200'],
];

/** Number of lobes and how deep they are; 0 lobes is a circle. */
const SHAPES: [number, number][] = [
  [0, 0],
  [4, 0.085],
  [5, 0.06],
  [6, 0.055],
  [8, 0.05],
  [12, 0.035],
];

function outline([lobes, depth]: [number, number]): string {
  const steps = 180;
  const pts = Array.from({ length: steps }, (_, i) => {
    const a = (i / steps) * Math.PI * 2;
    const r = (50 / (1 + depth)) * (1 + depth * Math.cos(lobes * (a - Math.PI / 4)));
    return `${(50 + r * Math.cos(a)).toFixed(2)} ${(50 + r * Math.sin(a)).toFixed(2)}`;
  });
  return `M${pts.join('L')}Z`;
}

const PATHS = SHAPES.map(outline);

/**
 * The same colour and shape for someone everywhere they appear. People are
 * keyed `dev:<id>`, `near:<id>`…, transfers by the bare id: ignore the prefix.
 */
export function avatarLook(seed: string): { fill: string; ink: string; path: string } {
  let h = 2166136261;
  for (const c of seed.replace(/^[a-z]+:/, '')) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
  h = Math.imul(h ^ (h >>> 15), 0x85ebca6b) >>> 0;
  h = (h ^ (h >>> 13)) >>> 0;
  const [fill, ink] = COLORS[h % COLORS.length];
  return { fill, ink, path: PATHS[(h >>> 8) % PATHS.length] };
}
