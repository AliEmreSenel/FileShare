import { concat, equal, text, utf8 } from "./bytes.js";
import { sign, verify } from "./identity.js";
import { blake3 } from "./vendor.js";

export const MAX_MESSAGE = 2 * 1024 * 1024;
export const MAX_CHUNK = 1024 * 1024;
export const MAX_HASHES = 16384;
const MAX_MANIFEST_FILES = 50_000; // Smallest valid entry is 39 bytes within a 2 MiB offer.
const MANIFEST_CONTEXT = utf8("fileshare v2 manifest\0");
const RECORD_CONTEXT = utf8("fileshare v2 peer record\0");

class Reader {
  constructor(bytes) {
    this.bytes = bytes;
    this.at = 0;
  }
  take(size) {
    const end = this.at + size;
    if (end > this.bytes.length) throw new Error("Truncated postcard data");
    const result = this.bytes.subarray(this.at, end);
    this.at = end;
    return result;
  }
  uint(bits) {
    let value = 0n;
    for (let shift = 0; shift < bits; shift += 7) {
      const [byte] = this.take(1);
      value |= BigInt(byte & 127) << BigInt(shift);
      if (byte < 128) {
        if (value >= (1n << BigInt(bits))) throw new Error("Postcard integer overflow");
        return bits > 32 ? value : Number(value);
      }
    }
    throw new Error("Invalid postcard integer");
  }
  length(maximum) {
    const size = this.uint(32);
    if (size > maximum) throw new Error("Postcard length exceeds limit");
    return size;
  }
  flag() {
    const [byte] = this.take(1);
    if (byte > 1) throw new Error("Invalid postcard discriminant");
    return byte === 1;
  }
  end() {
    if (this.at !== this.bytes.length) throw new Error("Trailing postcard bytes");
  }
}

class Writer {
  constructor() {
    this.bytes = new Uint8Array(256);
    this.at = 0;
  }
  put(bytes) {
    const end = this.at + bytes.length;
    if (end > MAX_MESSAGE) throw new Error("Postcard message exceeds limit");
    if (end > this.bytes.length) {
      const next = new Uint8Array(Math.min(MAX_MESSAGE, Math.max(end, this.bytes.length * 2)));
      next.set(this.bytes);
      this.bytes = next;
    }
    this.bytes.set(bytes, this.at);
    this.at = end;
  }
  uint(value, bits) {
    let number = BigInt(value);
    if (number < 0 || number >= (1n << BigInt(bits))) throw new Error("Postcard integer overflow");
    const bytes = [];
    while (number >= 128n) {
      bytes.push(Number(number & 127n) | 128);
      number >>= 7n;
    }
    bytes.push(Number(number));
    this.put(bytes);
  }
  flag(value) { this.put([Number(!!value)]); }
  finish() { return this.bytes.slice(0, this.at); }
}

const uint = (bits) => [(r) => r.uint(bits), (w, v) => w.uint(v, bits)];
const [u16, u32, u64] = [uint(16), uint(32), uint(64)];
const i64 = [(r) => {
  const zigzag = r.uint(64);
  return (zigzag >> 1n) ^ -(zigzag & 1n);
}, (w, value) => {
  const n = BigInt(value);
  if (n < -(1n << 63n) || n >= (1n << 63n)) throw new Error("Postcard integer overflow");
  w.uint((n << 1n) ^ (n >> 63n), 64);
}];
const bool = [(r) => r.flag(), (w, value) => w.flag(value)];
const fixed = (n) => [(r) => r.take(n), (w, value) => {
  if (value.length !== n) throw new Error("Wrong fixed postcard length");
  w.put(value);
}];
const bytes = (max) => [(r) => r.take(r.length(max)), (w, value) => {
  if (value.length > max) throw new Error("Postcard length exceeds limit");
  w.uint(value.length, 32);
  w.put(value);
}];
const string = (max) => [(r) => text(bytes(max)[0](r)), (w, value) => bytes(max)[1](w, utf8(value))];
const option = ([read, write]) => [(r) => r.flag() ? read(r) : null, (w, value) => {
  w.flag(value != null);
  if (value != null) write(w, value);
}];
const vec = (max, [read, write], minimum = 1) => [(r) => {
  const length = r.length(max);
  if (length * minimum > r.bytes.length - r.at) throw new Error("Truncated postcard array");
  return Array.from({ length }, () => read(r));
}, (w, values) => {
  if (values.length > max) throw new Error("Postcard array exceeds limit");
  w.uint(values.length, 32);
  for (const value of values) write(w, value);
}];
const struct = (fields) => [(r) => {
  const value = {};
  for (const [key, [read]] of Object.entries(fields)) value[key] = read(r);
  return value;
}, (w, value) => {
  for (const [key, [, write]] of Object.entries(fields)) write(w, value[key]);
}];
const tuple = (fields) => [(r) => fields.map(([read]) => read(r)), (w, values) => {
  if (!Array.isArray(values) || values.length !== fields.length) throw new Error("Invalid postcard tuple");
  fields.forEach(([, write], idx) => write(w, values[idx]));
}];
const enumeration = (variants) => {
  const names = Object.keys(variants);
  return [(r) => {
    const type = names[r.uint(32)];
    if (!type) throw new Error("Unknown postcard enum variant");
    return { type, ...variants[type][0](r) };
  }, (w, value) => {
    const index = names.indexOf(value.type);
    if (index < 0) throw new Error("Unknown postcard enum variant");
    w.uint(index, 32);
    variants[value.type][1](w, value);
  }];
};

const id = fixed(16);
const hash = fixed(32);
const peer = fixed(32);
const empty = struct({});
const signed = (max) => struct({ bytes: bytes(max), sig: bytes(64) });
const signedManifest = signed(MAX_MESSAGE);
const signedRecord = signed(8192);
const range = struct({ start: u64, count: u32 });
const file = struct({
  path: string(4096), size: u64, root: hash, mode: option(u32), mtime: option(i64), mime: option(string(255)),
});
const manifest = struct({
  version: u16, id, sender: peer, recipient: option(peer), createdAt: u64, chunkSize: u32,
  files: vec(MAX_MANIFEST_FILES, file, 38), message: option(string(4096)),
});
const record = struct({
  peer, seq: u64, expiresAt: u64, name: option(string(128)), handle: option(string(1024)),
  addresses: vec(64, string(2048)),
});
const reply = enumeration({
  Accept: struct({ files: vec(MAX_MANIFEST_FILES, u32) }),
  Reject: struct({ reason: string(4096) }),
  Pending: empty,
});
const control = enumeration({
  Pause: empty, Resume: empty, Cancel: struct({ reason: string(4096) }),
});
const role = enumeration({ Sender: empty, Receiver: empty });
const errorCode = enumeration({
  UnknownTransfer: empty, NotAuthorized: empty, SourceChanged: empty, SourceUnavailable: empty, Internal: empty,
});

const message = enumeration({
  Hello: struct({ version: u16, agent: string(256), features: vec(64, string(1024)) }),
  Offer: struct({ manifest: signedManifest }),
  OfferReply: struct({ id, reply }),
  GetHashes: struct({ id, file: u32, start: u64, count: u32 }),
  Hashes: struct({ id, file: u32, start: u64, hashes: vec(MAX_HASHES, hash, 32) }),
  Request: struct({ id, file: u32, ranges: vec(1024, range, 2) }),
  Chunk: struct({ id, file: u32, index: u64, data: bytes(MAX_CHUNK) }),
  Control: struct({ id, control }),
  Resume: struct({ id, role, digest: hash, paused: bool }),
  Done: struct({ id }),
  Error: struct({ id: option(id), code: errorCode, message: string(4096) }),
  Ping: struct({ n: u64 }),
  Pong: struct({ n: u64 }),
  FileFailed: struct({ id, file: u32, reason: string(4096) }),
  Profile: struct({ name: option(string(128)) }),
  // zstd-compressed chunk: only sent to peers that list "zstd", which this
  // client doesn't, so it never arrives here. Kept so later variants line up.
  ChunkZ: struct({ id, file: u32, index: u64, data: bytes(MAX_CHUNK) }),
  Have: struct({ id, file: u32, ranges: vec(1024, range, 2) }),
  GetChunkMap: struct({ id, file: u32, start: u64, count: u32 }),
  ChunkMap: struct({ id, file: u32, start: u64, chunks: vec(MAX_HASHES, tuple([u32, hash]), 33) }),
});

function encode(codec, value) {
  const writer = new Writer();
  codec[1](writer, value);
  return writer.finish();
}

function decode(codec, data) {
  if (data.length > MAX_MESSAGE) throw new Error("Postcard message exceeds limit");
  const reader = new Reader(data);
  const value = codec[0](reader);
  reader.end();
  return value;
}

function checkMessage(msg) {
  if ((msg.type === "GetHashes" || msg.type === "GetChunkMap") && msg.count > MAX_HASHES) {
    throw new Error("Too many hashes requested");
  }
  if (msg.type === "ChunkMap") {
    for (const [len] of msg.chunks) {
      if (len < 1 || len > MAX_CHUNK) throw new Error("Invalid CDC chunk length");
    }
  }
  return msg;
}

export const encodeMessage = (msg) => encode(message, checkMessage(msg));
export const decodeMessage = (data) => checkMessage(decode(message, data));
export const encodeManifest = (value) => encode(manifest, value);
export const decodeManifest = (data) => decode(manifest, data);

export function checkedPath(path) {
  if (!path || utf8(path).length > 4096) throw new Error("Invalid file path length");
  for (const part of path.split("/")) {
    if (!part || part === "." || part === ".." || utf8(part).length > 255
        || /[\u0000-\u001f\u007f-\u009f\\:<>"|?*]/u.test(part)
        || /[ .]$/.test(part) || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part)) {
      throw new Error(`Unsafe file path: ${path}`);
    }
  }
  return path;
}

export function checkedManifest(value) {
  if ((value.version !== 2 && value.version !== 3) || value.chunkSize < 4096 || value.chunkSize > MAX_CHUNK
      || !value.files.length || value.files.length > MAX_MANIFEST_FILES) throw new Error("Invalid FileShare manifest");
  const paths = new Set();
  const directories = new Map();
  let total = 0n;
  for (const file of value.files) {
    checkedPath(file.path);
    const folded = file.path.normalize("NFC").toLowerCase();
    if (paths.has(folded)) throw new Error("Duplicate file paths");
    paths.add(folded);
    total += file.size;
    if (total > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("Offer is too large for this browser");
  }
  for (const file of value.files) {
    let prefix = "";
    for (const part of file.path.split("/").slice(0, -1)) {
      prefix = prefix ? prefix + "/" + part : part;
      const folded = prefix.normalize("NFC").toLowerCase();
      if (paths.has(folded)) throw new Error("A file is also used as a directory");
      if (directories.has(folded) && directories.get(folded) !== prefix) throw new Error("Conflicting directory names");
      directories.set(folded, prefix);
    }
  }
  return value;
}

export async function signManifest(value, identity) {
  const bytes = encodeManifest(checkedManifest(value));
  return { bytes, sig: await sign(identity, concat(MANIFEST_CONTEXT, bytes)) };
}

export async function verifyManifest(signed, remote, local) {
  const value = decodeManifest(signed.bytes);
  if (!equal(value.sender, remote) || !await verify(remote, signed.sig, concat(MANIFEST_CONTEXT, signed.bytes))) {
    throw new Error("Offer signature does not match the authenticated peer");
  }
  if (value.recipient && !equal(value.recipient, local)) throw new Error("Offer is addressed to another device");
  return checkedManifest(value);
}

export async function signPeerRecord(value, identity) {
  const data = encode(record, value);
  if (data.length > 8192) throw new Error("Peer record is too large");
  return encode(signedRecord, { bytes: data, sig: await sign(identity, concat(RECORD_CONTEXT, data)) });
}

export async function verifyPeerRecord(data, now = Date.now()) {
  const { bytes, sig } = decode(signedRecord, data);
  const value = decode(record, bytes);
  if (value.expiresAt < BigInt(Math.floor(now / 1000))
      || !await verify(value.peer, sig, concat(RECORD_CONTEXT, bytes))) throw new Error("Invalid signed peer record");
  return value;
}

export const manifestDigest = (signed) => blake3(signed.bytes);
export const chunkHash = (data) => blake3(data, { context: utf8("fileshare v2 chunk") });
export function fileRoot(chunkSize, size, hashes) {
  const header = new Uint8Array(12);
  const view = new DataView(header.buffer);
  view.setUint32(0, chunkSize, true);
  view.setBigUint64(4, BigInt(size), true);
  const state = blake3.create({ context: utf8("fileshare v2 root") });
  state.update(header);
  for (const hash of hashes) state.update(hash);
  return state.digest();
}

export function cdcFileRoot(pairs) {
  const lenBuf = new Uint8Array(4);
  const view = new DataView(lenBuf.buffer);
  const state = blake3.create({ context: utf8("fileshare v3 cdc file root\0") });
  for (const [len, h] of pairs) {
    view.setUint32(0, len, true);
    state.update(lenBuf);
    state.update(h);
  }
  return state.digest();
}
