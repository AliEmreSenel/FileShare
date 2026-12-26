import { expect, test, vi } from 'vitest';

/** A tab that's closed does nothing any more. */
class Closed extends Error {}
/** How much it still changes before that. */
let left = Infinity;
/** Which change from now fails: one that isn't made, in a tab that goes on. */
let fails = 0;
function change(half: () => void, all: () => void) {
  if (left <= 0) throw new Closed();
  if (fails > 0 && --fails === 0) throw new Failed('UnknownError');
  // Before it, in the middle of it, or after it.
  if (--left === 0) throw new Closed();
  half();
  if (--left === 0) throw new Closed();
  all();
}

class Failed extends Error {
  constructor(readonly name: string) {
    super(name);
  }
}

const none = () => {};

/** What this browser says of a file that's open. */
let inUse = 'NoModificationAllowedError';
/** The browser forgot what was open. */
let lost = false;
/** How often a folder was looked for. */
let looks = 0;

class FakeFile {
  readonly kind = 'file';
  data = new Uint8Array();
  open = false;
  constructor(
    public dir: FakeFolder,
    public name: string,
  ) {}

  getFile = async () => ({
    size: this.data.length,
    slice: (from: number, to: number) => this.data.slice(from, to),
  });

  createSyncAccessHandle = async () => {
    if (this.open) throw new Failed(inUse);
    this.open = true;
    return {
      getSize: () => {
        if (lost) throw new Failed('InvalidStateError');
        return this.data.length;
      },
      read: (to: Uint8Array, { at }: { at: number }) => {
        const part = this.data.subarray(at, at + to.length);
        to.set(part);
        return part.length;
      },
      write: (from: Uint8Array, { at }: { at: number }) => {
        const all = from.slice();
        const put = (part: Uint8Array) => {
          const data = new Uint8Array(Math.max(this.data.length, at + part.length));
          data.set(this.data);
          data.set(part, at);
          this.data = data;
        };
        change(
          () => put(all.subarray(0, all.length / 2)),
          () => put(all),
        );
        return all.length;
      },
      truncate: (size: number) => change(none, () => (this.data = this.data.slice(0, size))),
      flush: none,
      close: () => (this.open = false),
    };
  };

  /** Browsers differ in whether they do it if `name` is there. */
  move = async (dir: FakeFolder, name: string) => {
    if (lost) throw new Failed('UnknownError');
    if (this.open || dir.has.get(name)?.open) throw new Failed(inUse);
    if (browser === 'moves elsewhere' && dir.has.has(name)) throw new Failed('UnknownError');
    change(none, () => {
      this.dir.has.delete(this.name);
      dir.has.set(name, this);
      [this.dir, this.name] = [dir, name];
    });
  };
}

class FakeFolder {
  readonly kind = 'directory';
  readonly open = false;
  has = new Map<string, FakeFile | FakeFolder>();
  gone = false;

  private async get(name: string, kind: string, make: () => FakeFile | FakeFolder, create = false) {
    if (this.gone) throw new Failed('NotFoundError');
    if (!this.has.has(name) && create) change(none, () => this.has.set(name, make()));
    const there = this.has.get(name);
    if (!there) throw new Failed('NotFoundError');
    if (there.kind !== kind) throw new Failed('TypeMismatchError');
    return there;
  }
  getFileHandle(name: string, how?: { create: boolean }) {
    return this.get(name, 'file', () => new FakeFile(this, name), how?.create);
  }
  getDirectoryHandle(name: string, how?: { create: boolean }) {
    looks++;
    return this.get(name, 'directory', () => new FakeFolder(), how?.create);
  }
  removeEntry = async (name: string) => {
    if (!this.has.has(name)) throw new Failed('NotFoundError');
    change(none, () => this.has.delete(name));
  };
}

let browser: 'moves' | 'moves elsewhere';
let disk: FakeFolder;

/** The program in a tab, with its files. */
async function openTab() {
  // The browser closes what the last one had open.
  const closed = (dir: FakeFolder) => {
    for (const it of dir.has.values()) it instanceof FakeFolder ? closed(it) : (it.open = false);
  };
  closed(disk);
  vi.resetModules();
  const said = vi.fn();
  const worker: { onmessage?: (e: unknown) => void; postMessage: typeof said } = { postMessage: said };
  vi.stubGlobal('self', worker);
  vi.stubGlobal('navigator', { storage: { getDirectory: async () => disk } });
  vi.stubGlobal('FileReaderSync', class {
    readAsArrayBuffer = (part: Uint8Array) => part;
  });
  await import('./files.worker');

  const memory = new WebAssembly.Memory({ initial: 1, maximum: 1, shared: true });
  worker.onmessage!({ data: { memory } });
  await vi.waitFor(() => expect(said).toHaveBeenCalled(), { interval: 0 });
  expect(said).toHaveBeenLastCalledWith(null);
  const port: { onmessage?: (e: unknown) => void } = {};
  worker.onmessage!({ data: { port } });

  const ask = async (call: string, ...args: (number | bigint)[]) => {
    const answer = new Int32Array(new SharedArrayBuffer(8));
    port.onmessage!({ data: { call, args, answer } });
    await vi.waitFor(() => expect(answer[0]).toBe(1), { interval: 0 });
    return answer[1];
  };
  const put = (at: number, text: string) => {
    const bytes = new TextEncoder().encode(text);
    new Uint8Array(memory.buffer).set(bytes, at);
    return [at, bytes.length] as const;
  };
  const must = async (code: Promise<number>) => {
    if ((await code) !== 0) throw new Failed('not saved');
  };
  /** As `write_atomic` does it. */
  const save = async (name: string, text: string) => {
    const [temporary, CREATE, EMPTY] = [`.${name}.tmp0`, 1, 8];
    await must(ask('path_open', 3, 0, ...put(100, temporary), CREATE | EMPTY, 0n, 0n, 0, 0));
    const fd = new DataView(memory.buffer).getUint32(0, true);
    const [at, length] = put(300, text);
    new DataView(memory.buffer).setUint32(8, at, true);
    new DataView(memory.buffer).setUint32(12, length, true);
    await must(ask('fd_write', fd, 8, 1, 0));
    await must(ask('fd_sync', fd));
    await must(ask('fd_close', fd));
    await must(ask('path_rename', 3, ...put(100, temporary), 3, ...put(200, name)));
  };
  return { save, ask, put, said };
}

const there = (name: string) => {
  const file = (disk.has.get('fileshare') as FakeFolder).has.get(name) as FakeFile | undefined;
  return file && new TextDecoder().decode(file.data);
};

// Settings, contacts and transfers are saved like this. In whichever moment the
// tab is closed, and again while the next one starts, one of the two is there,
// and it's the new one if the program was told so.
test.each(['moves', 'moves elsewhere'] as const)(
  "what's saved survives closing the tab, in a browser that %s",
  async (which) => {
    browser = which;
    vi.spyOn(console, 'error').mockImplementation(none);
    let [done, times] = [false, 0];
    for (let first = 1; !done; first++) {
      for (let second = 1; ; second++, times++) {
        disk = new FakeFolder();
        left = Infinity;
        await (await openTab()).save('settings', 'the old ones');

        const tab = await openTab();
        // Whatever fails is said, and changes nothing.
        fails = second;
        const [saved, failed] = [await tab.save('settings', 'mid').then(() => true, () => false), fails === 0];
        fails = 0;
        expect(there('settings'), `${second} fails`).toBe(saved ? 'mid' : 'the old ones');
        expect(saved || failed).toBe(true);
        await tab.save('settings', 'the old ones');
        left = first;
        done = await tab.save('settings', 'new').then(() => true, () => false);

        left = second;
        const opens = await openTab().then(() => left > 0, () => false);
        left = Infinity;
        if (!opens) await openTab();
        const is = there('settings');
        expect(done ? ['new'] : ['the old ones', 'new'], `${first} ${second}`).toContain(is);

        await (await openTab()).save('settings', 'newer');
        expect(there('settings')).toBe('newer');
        if (opens) break;
      }
    }
    expect(times).toBeGreaterThan(10);
  },
);

test.each(['NoModificationAllowedError', 'InvalidStateError'])(
  'it waits until a tab that was just closed let go of its files, where that is a %s',
  async (name) => {
    [disk, browser, inUse] = [new FakeFolder(), 'moves', name];
    await (await openTab()).save('settings', 'old');
    const next = openTab();
    const moving = (disk.has.get('fileshare') as FakeFolder).has.get('.moving') as FakeFile;
    moving.open = true;
    setTimeout(() => (moving.open = false), 150);
    await (await next).save('settings', 'new');
    expect(there('settings')).toBe('new');
  },
);

test('many files in a folder take no more looks for that folder than one', async () => {
  [disk, browser] = [new FakeFolder(), 'moves'];
  const { ask, put } = await openTab();
  const [CREATE, NOT_THERE] = [1, 44];
  const make = async (path: string) => expect(await ask('path_create_directory', 3, ...put(100, path))).toBe(0);
  const open = (path: string) => ask('path_open', 3, 0, ...put(100, path), CREATE, 0n, 0n, 0, 0);
  for (const path of ['downloads', 'downloads/a', 'downloads/a/deep']) await make(path);
  looks = 0;
  for (let i = 0; i < 100; i++) expect(await open(`downloads/a/deep/${i}`)).toBe(0);
  expect(looks).toBeLessThan(5);
  // The page deletes what it has handed over. It's a new one after that.
  const downloads = (disk.has.get('fileshare') as FakeFolder).has.get('downloads') as FakeFolder;
  const before = downloads.has.get('a') as FakeFolder;
  downloads.has.delete('a');
  before.gone = (before.has.get('deep') as FakeFolder).gone = true;
  expect(await ask('path_create_directory', 3, ...put(100, 'downloads/a/deep'))).toBe(NOT_THERE);
  await make('downloads/a');
  await make('downloads/a/deep');
  expect(await open('downloads/a/deep/new')).toBe(0);
  expect([...((downloads.has.get('a') as FakeFolder).has.get('deep') as FakeFolder).has.keys()]).toEqual(['new']);
});

test('it says so if the browser lost what was open', async () => {
  [disk, browser] = [new FakeFolder(), 'moves elsewhere'];
  vi.spyOn(console, 'error').mockImplementation(none);
  const { save, said } = await openTab();
  // One thing that fails isn't that.
  fails = 3;
  await save('settings', 'new').catch(none);
  fails = 0;
  expect(said).toHaveBeenCalledTimes(1);
  lost = true;
  await expect(save('settings', 'new')).rejects.toThrow();
  lost = false;
  expect(said).toHaveBeenLastCalledWith(expect.stringContaining('lost its files'));
});
