export const utf8 = (text) => new TextEncoder().encode(text);
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
export const text = (bytes) => decoder.decode(bytes);
export const random = (length) => crypto.getRandomValues(new Uint8Array(length));
export const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
export function unhex(value) {
  if (!/^(?:[0-9a-f]{2})*$/i.test(value)) throw new Error("Invalid hex");
  return Uint8Array.from(value.match(/../g) ?? [], (byte) => parseInt(byte, 16));
}

export function concat(...parts) {
  const result = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function equal(a, b) {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

export function compare(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export function base64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(binary);
}

export function unbase64(value, maxLength) {
  if (typeof value !== "string" || value.length > Math.ceil(maxLength / 3) * 4) {
    throw new Error("Unsupported base64 length");
  }
  const bytes = Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
  if (bytes.length > maxLength) throw new Error("Base64 value too large");
  return bytes;
}

const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";
export function peerId(bytes) {
  let result = "";
  let pending = 0;
  let bits = 0;
  for (const byte of bytes) {
    pending = (pending << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      result += BASE32[(pending >>> bits) & 31];
    }
  }
  if (bits) result += BASE32[(pending << (5 - bits)) & 31];
  return result;
}

export function peerBytes(id) {
  if (typeof id !== "string" || !/^[a-z2-7]{52}$/.test(id)) throw new Error("Invalid peer id");
  let pending = 0;
  let bits = 0;
  const bytes = [];
  for (const letter of id) {
    pending = (pending << 5) | BASE32.indexOf(letter);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((pending >>> bits) & 255);
    }
  }
  if (pending & ((1 << bits) - 1)) throw new Error("Invalid peer id padding");
  return Uint8Array.from(bytes);
}

export function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; });
  return { promise, resolve, reject };
}

export async function deadline(promise, ms, message) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export class ByteStream {
  #queue = [];
  #offset = 0;
  #length = 0;
  #closed;
  #wake;

  constructor(write, close, info = "Direct") {
    this.write = write;
    this._close = close;
    this.info = info;
  }

  push(bytes) {
    if (this.#closed || bytes.length === 0) return;
    if (this.#length + bytes.length > 4 * 1024 * 1024 || this.#queue.length >= 512) {
      this.close(new Error("Link receive buffer is full"));
      return;
    }
    this.#queue.push(bytes);
    this.#length += bytes.length;
    this.#wake?.resolve();
  }

  close(error = new Error("Link closed")) {
    if (this.#closed) return;
    this.#closed = error;
    this.#wake?.resolve();
    this._close();
  }

  async read(length) {
    if (this.#wake || !Number.isInteger(length) || length < 0 || length > 65535) {
      throw new Error("Invalid link read");
    }
    try {
      while (this.#length < length) {
        if (this.#closed) throw this.#closed;
        this.#wake = deferred();
        await deadline(this.#wake.promise, 45_000, "Link read timed out");
      }
    } finally {
      this.#wake = undefined;
    }
    const result = new Uint8Array(length);
    let at = 0;
    while (at < length) {
      const first = this.#queue[0];
      const count = Math.min(first.length - this.#offset, length - at);
      result.set(first.subarray(this.#offset, this.#offset + count), at);
      at += count;
      this.#offset += count;
      if (this.#offset === first.length) {
        this.#queue.shift();
        this.#offset = 0;
      }
    }
    this.#length -= length;
    return result;
  }
}

export async function writeRecord(stream, bytes) {
  if (bytes.length > 65535) throw new Error("Record too large");
  await stream.write(concat(Uint8Array.of(bytes.length >>> 8, bytes.length & 255), bytes));
}

export async function readRecord(stream, maxLength = 65535) {
  const length = await stream.read(2);
  const size = (length[0] << 8) | length[1];
  if (size > maxLength) throw new Error("Record too large");
  return stream.read(size);
}
