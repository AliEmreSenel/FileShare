// @ts-nocheck: there are no types for Node here, only for the page.
import { execFileSync } from 'node:child_process';
import { closeSync, mkdtempSync, openSync, rmSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, expect, test } from 'vitest';
import { around, checksum, type Zipped } from './zip';

const folder = mkdtempSync(join(tmpdir(), 'fileshare-zip-'));
afterAll(() => rmSync(folder, { recursive: true }));

const bytes = (length: number, seed: number) => {
  const all = new Uint8Array(length);
  for (let i = 0; i < length; i++) all[i] = (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 16;
  return all;
};

/** What another program finds in it: Python's own `zipfile`. */
function read(files: (Zipped & { data?: Uint8Array })[]) {
  const at = join(folder, 'some.zip');
  const { before, after } = around(files);
  const out = openSync(at, 'w');
  let end = 0;
  let next: Uint8Array[] = [];
  const write = () => {
    end += writeSync(out, Buffer.concat(next), 0, null, end);
    next = [];
  };
  files.forEach((f, i) => {
    next.push(before[i]);
    if (f.data) next.push(f.data);
    else {
      write();
      // Nothing is written there, so it takes no room.
      end += f.size;
    }
  });
  next.push(...after);
  write();
  closeSync(out);
  const look = `
import sys, json, zipfile
z = zipfile.ZipFile(sys.argv[1])
all = z.infolist()
print(json.dumps({
  'wrong': z.testzip() if len(all) < 9 and sum(i.file_size for i in all) < 1 << 20 else None,
  'files': [[i.filename, i.file_size, i.date_time] for i in all],
  'last': z.open(all[-1]).read(4).hex(),
}))`;
  const said = execFileSync('python3', ['-c', look, at], { maxBuffer: 1 << 28 });
  return JSON.parse(said.toString()) as { wrong: string | null; files: [string, number, number[]][]; last: string };
}

const file = (path: string, data: Uint8Array<ArrayBuffer>, changed = new Date(2026, 11, 26, 3, 4, 6)) => ({
  path,
  size: data.length,
  sum: checksum(data),
  changed,
  data,
});

test('other programs read it', () => {
  const files = [
    file('one.bin', bytes(100_003, 1)),
    file('nothing.txt', bytes(0, 0)),
    file('trip/Ağrı ✈️/a "b".jpg', bytes(77, 2)),
    file('old', bytes(8, 3), new Date(1970, 0, 1)),
  ];
  const got = read(files);
  expect(got.wrong).toBeNull();
  expect(got.files.map(([name, size]) => [name, size])).toEqual(files.map((f) => [f.path, f.size]));
  expect(got.files[0][2]).toEqual([2026, 12, 26, 3, 4, 6]);
  expect(got.files[3][2]).toEqual([1980, 1, 1, 0, 0, 0]);
});

test('also with more than 4 GB, and with more than 65,535 files', () => {
  const small = file('after.bin', bytes(50, 4));
  const huge = (path: string, size: number): Zipped => ({ path, size, sum: 0, changed: new Date() });
  // One that's too big itself, and ones that only begin too far in.
  for (const sizes of [[5 * 2 ** 30], [3 * 2 ** 30, 3 * 2 ** 30], [2 ** 32 - 1], [2 ** 32 - 2]]) {
    const got = read([...sizes.map((size, i) => huge(`huge${i}`, size)), small]);
    expect(got.files.map((f) => f[1])).toEqual([...sizes, 50]);
    expect(got.last).toBe(Buffer.from(small.data.subarray(0, 4)).toString('hex'));
  }
  const many = Array.from({ length: 65_536 }, (_, i) => file(`many/${i}`, bytes(3, i)));
  expect(read(many).files.length).toBe(65_536);
});

test('the sum is the same in pieces', () => {
  const all = bytes(10_007, 9);
  expect(checksum(new TextEncoder().encode('123456789'))).toBe(0xcbf43926);
  for (const cut of [0, 1, 7, 8, 5000, 10_007]) {
    expect(checksum(all.slice(cut), checksum(all.slice(0, cut)))).toBe(checksum(all));
  }
  // Also from the middle of something bigger.
  expect(checksum(all.subarray(3, 1000))).toBe(checksum(all.slice(3, 1000)));
});
