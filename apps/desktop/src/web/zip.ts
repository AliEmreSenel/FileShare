// One .zip of many files, each stored as it is: they are big, or packed
// already. It's a few lines around them, so nothing is copied to make it.

export interface Zipped {
  /** With the folders it's in. */
  path: string;
  size: number;
  /** Of what's in it (`checksum`). */
  sum: number;
  changed: Date;
}

const TABLES = Array.from({ length: 8 }, () => new Uint32Array(256));
for (let i = 0; i < 256; i++) {
  let sum = i;
  for (let bit = 0; bit < 8; bit++) sum = sum & 1 ? (sum >>> 1) ^ 0xedb88320 : sum >>> 1;
  TABLES[0][i] = sum;
}
for (let i = 0; i < 256; i++) {
  for (let t = 1; t < 8; t++) TABLES[t][i] = (TABLES[t - 1][i] >>> 8) ^ TABLES[0][TABLES[t - 1][i] & 255];
}

/** CRC-32, of more than what `before` was of. Eight bytes at a time. */
export function checksum(data: Uint8Array<ArrayBuffer>, before = 0): number {
  const [a, b, c, d, e, f, g, h] = TABLES;
  const words = new DataView(data.buffer, data.byteOffset, data.length);
  let sum = ~before;
  let at = 0;
  for (; at + 8 <= data.length; at += 8) {
    const one = sum ^ words.getUint32(at, true);
    const two = words.getUint32(at + 4, true);
    sum =
      h[one & 255] ^ g[(one >>> 8) & 255] ^ f[(one >>> 16) & 255] ^ e[one >>> 24] ^
      d[two & 255] ^ c[(two >>> 8) & 255] ^ b[(two >>> 16) & 255] ^ a[two >>> 24];
  }
  for (; at < data.length; at++) sum = (sum >>> 8) ^ a[(sum ^ data[at]) & 255];
  return ~sum >>> 0;
}

const MOST = 0xffffffff;
const NAMES_ARE_UTF8 = 1 << 11;

/** Numbers of 2, 4 or 8 bytes, and texts, one after the other. */
function row(...parts: ([2 | 4 | 8, number] | Uint8Array)[]): Uint8Array<ArrayBuffer> {
  const all = new Uint8Array(parts.reduce((n, p) => n + (p instanceof Uint8Array ? p.length : p[0]), 0));
  const view = new DataView(all.buffer);
  let at = 0;
  for (const p of parts) {
    if (p instanceof Uint8Array) {
      all.set(p, at);
      at += p.length;
      continue;
    }
    const [length, n] = p;
    if (length === 2) view.setUint16(at, n, true);
    else if (length === 4) view.setUint32(at, n, true);
    else view.setBigUint64(at, BigInt(n), true);
    at += length;
  }
  return all;
}

/** As old as the format: two seconds is the least, 1980 the first year and 2107
 * the last. */
function time(changed: Date): [[2, number], [2, number]] {
  const year = changed.getFullYear();
  const t = year >= 1980 && year < 2108 ? changed : new Date(1980, 0);
  return [
    [2, (t.getHours() << 11) | (t.getMinutes() << 5) | (t.getSeconds() >> 1)],
    [2, ((t.getFullYear() - 1980) << 9) | ((t.getMonth() + 1) << 5) | t.getDate()],
  ];
}

/** What goes before each file, and what goes after all of them. */
export function around(files: Zipped[]): { before: Uint8Array<ArrayBuffer>[]; after: Uint8Array<ArrayBuffer>[] } {
  const before: Uint8Array<ArrayBuffer>[] = [];
  const list: Uint8Array<ArrayBuffer>[] = [];
  let at = 0;
  for (const { path, size, sum, changed } of files) {
    const name = new TextEncoder().encode(path);
    // What doesn't fit into 4 bytes is said again, longer.
    const big = size >= MOST;
    const far = at >= MOST;
    const needs: [2, number] = [2, big || far ? 45 : 20];
    const about: [2 | 4, number][] = [
      needs, [2, NAMES_ARE_UTF8], [2, 0], ...time(changed), [4, sum], [4, big ? MOST : size], [4, big ? MOST : size], [2, name.length],
    ];
    const longer = (more: number[]) =>
      more.length ? row([2, 1], [2, 8 * more.length], ...more.map((n): [8, number] => [8, n])) : row();
    const inFront = longer(big ? [size, size] : []);
    before.push(row([4, 0x04034b50], ...about, [2, inFront.length], name, inFront));
    const inList = longer([...(big ? [size, size] : []), ...(far ? [at] : [])]);
    // Made by a Unix, so that its rights are read: a file all can read.
    list.push(
      row([4, 0x02014b50], [2, (3 << 8) | 45], ...about, [2, inList.length], [2, 0], [2, 0], [2, 0],
        [4, (0o100644 << 16) >>> 0], [4, far ? MOST : at], name, inList),
    );
    at += before.at(-1)!.length + size;
  }
  const length = list.reduce((n, l) => n + l.length, 0);
  const count = files.length;
  if (at >= MOST || length >= MOST || count >= 0xffff) {
    list.push(
      row([4, 0x06064b50], [8, 44], [2, (3 << 8) | 45], [2, 45], [4, 0], [4, 0], [8, count], [8, count], [8, length], [8, at]),
      row([4, 0x07064b50], [4, 0], [8, at + length], [4, 1]),
    );
  }
  const [few, short, near] = [Math.min(count, 0xffff), Math.min(length, MOST), Math.min(at, MOST)];
  list.push(row([4, 0x06054b50], [2, 0], [2, 0], [2, few], [2, few], [4, short], [4, near], [2, 0]));
  return { before, after: list };
}
