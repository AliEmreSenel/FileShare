// What the program takes for an operating system (WASI): files, which another
// worker has (files.worker.ts), clocks, random numbers and threads.
import type { Message } from './messages';

const OK = 0;
const BAD_FILE = 8;

/** What files.worker.ts does, each with the program's own arguments. */
const FILE_CALLS = [
  'fd_close',
  'fd_fdstat_get',
  'fd_filestat_get',
  'fd_filestat_set_size',
  'fd_filestat_set_times',
  'fd_prestat_get',
  'fd_prestat_dir_name',
  'fd_read',
  'fd_readdir',
  'fd_seek',
  'fd_sync',
  'fd_write',
  'path_create_directory',
  'path_filestat_get',
  'path_open',
  'path_remove_directory',
  'path_rename',
  'path_unlink_file',
] as const;
export type FileCall = (typeof FILE_CALLS)[number];

export interface FileRequest {
  call: FileCall;
  args: (number | bigint)[];
  /** `[done, error]`: the asking thread waits for the first. */
  answer: Int32Array<SharedArrayBuffer>;
}

/** What all threads have in common: the last one's number, and from byte 8 on
 * the latest time that one of them was told. */
export function together(): SharedArrayBuffer {
  const all = new SharedArrayBuffer(16);
  new BigInt64Array(all, 8)[0] = BigInt(Date.now()) * 1_000_000n;
  return all;
}

export function system(
  memory: WebAssembly.Memory,
  together: SharedArrayBuffer,
  files: MessagePort,
  env: Record<string, string>,
  post: (message: Message) => void,
  spawn: (thread: number, start: number) => void,
): WebAssembly.Imports {
  const view = () => new DataView(memory.buffer);
  const answer = new Int32Array(new SharedArrayBuffer(8));
  const never = new Int32Array(new SharedArrayBuffer(4));
  const lastThread = new Int32Array(together, 0, 1);
  const latest = new BigInt64Array(together, 8);

  const ask = (call: FileCall, ...args: (number | bigint)[]) => {
    Atomics.store(answer, 0, 0);
    files.postMessage({ call, args, answer } satisfies FileRequest);
    Atomics.wait(answer, 0, 0);
    return answer[1];
  };
  const fileCalls = Object.fromEntries(
    FILE_CALLS.map((call) => [call, (...args: (number | bigint)[]) => ask(call, ...args)]),
  );

  const variables = Object.entries(env).map(([k, v]) => new TextEncoder().encode(`${k}=${v}\0`));

  /** From this worker's clock to the one of all. */
  let ahead = 0n;
  /** It never goes back, whichever thread asks. Each worker's own clock starts
   * with the worker, and none of them says by how much later than another: that
   * would have to be asked of the time of day, which goes on while the computer
   * sleeps, as those don't. */
  const steady = () => {
    const own = BigInt(Math.round(performance.now() * 1000)) * 1000n;
    for (let last = Atomics.load(latest, 0); ; ) {
      if (own + ahead <= last) {
        ahead = last - own;
        return last;
      }
      const other = Atomics.compareExchange(latest, 0, last, own + ahead);
      if (other === last) return own + ahead;
      last = other;
    }
  };
  const now = (clock: number) => (clock === 0 ? BigInt(Date.now()) * 1_000_000n : steady());

  return {
    env: { memory },
    wasi: {
      'thread-spawn': (start: number) => {
        const thread = Atomics.add(lastThread, 0, 1) + 1;
        spawn(thread, start);
        return thread;
      },
    },
    fileshare: {
      post: (kind: number, id: number, at: number, length: number) =>
        post({ kind: kind >>> 0, id: id >>> 0, data: copy(memory, at, length) }),
    },
    wasi_snapshot_preview1: {
      ...fileCalls,
      path_readlink: () => 28, // Nothing here is a link.
      random_get: (at: number, length: number) => {
        for (let done = 0; done < length; done += 65536) {
          const some = crypto.getRandomValues(new Uint8Array(Math.min(65536, length - done)));
          new Uint8Array(memory.buffer, (at >>> 0) + done, some.length).set(some);
        }
        return OK;
      },
      clock_time_get: (clock: number, _precision: bigint, at: number) => {
        view().setBigUint64(at >>> 0, now(clock), true);
        return OK;
      },
      environ_sizes_get: (count: number, size: number) => {
        view().setUint32(count >>> 0, variables.length, true);
        view().setUint32(size >>> 0, variables.reduce((n, v) => n + v.length, 0), true);
        return OK;
      },
      environ_get: (pointers: number, text: number) => {
        let at = text >>> 0;
        variables.forEach((v, i) => {
          view().setUint32((pointers >>> 0) + 4 * i, at, true);
          new Uint8Array(memory.buffer, at, v.length).set(v);
          at += v.length;
        });
        return OK;
      },
      // Only for sleeping: it has nothing else to wait for.
      poll_oneoff: (what: number, events: number, count: number, happened: number) => {
        const v = view();
        const EVERY = 48;
        let first = 0;
        let soonest = Infinity;
        for (let i = 0; i < count; i++) {
          const at = (what >>> 0) + i * EVERY;
          if (v.getUint8(at + 8) !== 0) return BAD_FILE;
          const clock = v.getUint32(at + 16, true);
          let wait = v.getBigUint64(at + 24, true);
          if (v.getUint16(at + 40, true) & 1) wait -= now(clock);
          if (Number(wait) < soonest) [first, soonest] = [at, Number(wait)];
        }
        Atomics.wait(never, 0, 0, Math.max(0, soonest / 1e6));
        const event = events >>> 0;
        v.setBigUint64(event, v.getBigUint64(first, true), true);
        v.setUint16(event + 8, 0, true);
        v.setUint8(event + 10, 0);
        v.setUint32(happened >>> 0, 1, true);
        return OK;
      },
      sched_yield: () => OK,
      proc_exit: (code: number) => {
        throw new Error(`FileShare stopped (${code})`);
      },
    },
  };
}

/** What's shared can't be handed on as it is. */
export function copy(memory: WebAssembly.Memory, at: number, length: number): ArrayBuffer {
  const data = new Uint8Array(length >>> 0);
  data.set(new Uint8Array(memory.buffer, at >>> 0, length >>> 0));
  return data.buffer;
}
