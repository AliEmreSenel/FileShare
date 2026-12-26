// One of the program's threads. It may wait as long as it likes.
import type { Message, ThreadStart } from './messages';
import { system } from './wasi';

export type FromThread =
  | Message
  | { spawn: number; start: number }
  /** This one has nothing left to do. */
  | { idle: true }
  | { crashed: string };

const post = (message: FromThread, transfer: Transferable[] = []) =>
  (self as unknown as Worker).postMessage(message, transfer);

let instance: Promise<WebAssembly.Instance>;

self.onmessage = async ({ data }: MessageEvent<ThreadStart | { thread: number; start: number }>) => {
  if ('module' in data) {
    const { module, memory, together, files } = data;
    const say = (m: Message) => post(m, [m.data]);
    const imports = system(memory, together, files, {}, say, (spawn, start) => post({ spawn, start }));
    instance = WebAssembly.instantiate(module, imports);
    return;
  }
  try {
    const run = (await instance).exports.wasi_thread_start as (thread: number, start: number) => void;
    run(data.thread, data.start);
    post({ idle: true });
  } catch (e) {
    post({ crashed: String(e) });
  }
};
