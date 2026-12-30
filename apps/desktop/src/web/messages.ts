// What FileShare's program in the browser and the page tell each other:
// numbered messages. crates/fileshare-web/src/host.rs has the same numbers.

/** From the program. */
export const Out = {
  Started: 0,
  Answer: 1,
  Refusal: 2,
  Event: 3,
  Notify: 4,
  OpenSocket: 10,
  MakePeer: 11,
  Text: 12,
  Binary: 13,
  Close: 14,
  Ask: 15,
} as const;

/** To the program. */
export const In = {
  Start: 0,
  Call: 1,
  Opened: 10,
  Text: 12,
  Binary: 13,
  Closed: 14,
  Answer: 15,
  Sent: 16,
} as const;

export interface Message {
  kind: number;
  id: number;
  data: ArrayBuffer;
}

/** The program's memory, in pages of 64 KiB, as .cargo/config.toml has it. */
export const MEMORY = { initial: 8192, maximum: 8192, shared: true } as const;

/** What a thread needs to run a part of the program. */
export interface ThreadStart {
  module: WebAssembly.Module;
  memory: WebAssembly.Memory;
  /** What the threads agree on (`Together`). */
  together: SharedArrayBuffer;
  /** Where the files are (files.worker.ts). */
  files: MessagePort;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const encode = (text: string) => encoder.encode(text).buffer as ArrayBuffer;
export const decode = (data: ArrayBuffer) => decoder.decode(data);

export function sent(bytes: number): ArrayBuffer {
  const data = new ArrayBuffer(4);
  new DataView(data).setUint32(0, bytes, true);
  return data;
}
