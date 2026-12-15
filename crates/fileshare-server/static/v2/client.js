import { concat, equal, hex, peerBytes, peerId, random, utf8 } from "./bytes.js";
import { fingerprint, sas, verify } from "./identity.js";
import { authenticate, parseCode } from "./noise.js";
import { RendezvousPool } from "./pool.js";
import { Rendezvous } from "./rendezvous.js";
import {
  MAX_CHUNK, MAX_HASHES, cdcFileRoot, chunkHash, checkedManifest, decodeManifest, decodeMessage, encodeMessage,
  fileRoot, manifestDigest, signManifest,
} from "./wire.js";
import { words } from "./words.js";

const baseName = (path) => path.split("/").pop() || path;

const PROTOCOL_VERSION = 2;
const DEFAULT_CHUNK_SIZE = 256 * 1024;
const MAX_INFLIGHT = 32;
const REQUEST_TIMEOUT_MS = 20_000;
const IDLE_TIMEOUT_MS = 45_000;
const KEEPALIVE_MS = 15_000;
const TICK_MS = 500;
const MAX_PENDING_OFFERS_PER_PEER = 16;

export function chunkCount(size, chunkSize) {
  const s = BigInt(size);
  const c = BigInt(chunkSize);
  return s === 0n ? 0 : Number((s + c - 1n) / c);
}

export function chunkLength(size, chunkSize, index) {
  const s = BigInt(size);
  const c = BigInt(chunkSize);
  const start = BigInt(index) * c;
  if (start >= s) return 0;
  const rem = s - start;
  return Number(rem < c ? rem : c);
}

export function createMemorySink(onFileComplete) {
  const chunksByFile = new Map();
  return {
    async open(fileIndex, entry) {
      chunksByFile.set(fileIndex, []);
      if (entry.size === 0n) return;
    },
    async writeChunk(fileIndex, chunkIndex, _offset, data) {
      const list = chunksByFile.get(fileIndex);
      if (!list) throw new Error("Sink file not open");
      list[chunkIndex] = data.slice();
    },
    async finishFile(fileIndex, entry) {
      const list = chunksByFile.get(fileIndex) ?? [];
      chunksByFile.delete(fileIndex);
      const blob = typeof Blob !== "undefined" ? new Blob(list, { type: entry.mime ?? "application/octet-stream" }) : concat(...list);
      await onFileComplete?.(fileIndex, entry, blob);
      return { path: entry.path, size: Number(entry.size), blob };
    },
    async abortFile(fileIndex) {
      chunksByFile.delete(fileIndex);
    },
  };
}

export function createDirectorySink(rootHandle) {
  const openFiles = new Map();

  async function resolveUniqueTarget(relPath) {
    const parts = relPath.split("/");
    const filename = parts.pop();
    let dir = rootHandle;
    for (const part of parts) {
      dir = await dir.getDirectoryHandle(part, { create: true });
    }
    const dot = filename.lastIndexOf(".");
    const stem = dot > 0 ? filename.slice(0, dot) : filename;
    const ext = dot > 0 ? filename.slice(dot) : "";
    for (let attempt = 0; attempt < 10_000; attempt++) {
      const candidate = attempt === 0 ? filename : `${stem} (${attempt})${ext}`;
      try {
        await dir.getFileHandle(candidate, { create: false });
      } catch (err) {
        if (err?.name === "NotFoundError") {
          const handle = await dir.getFileHandle(candidate, { create: true });
          return { dir, name: candidate, handle };
        }
        throw err;
      }
    }
    throw new Error(`Could not allocate unique filename for ${relPath}`);
  }

  return {
    async open(fileIndex, entry) {
      const target = await resolveUniqueTarget(entry.path);
      const writable = await target.handle.createWritable();
      openFiles.set(fileIndex, {
        ...target,
        writable,
        chain: Promise.resolve(),
        closed: false,
      });
    },
    writeChunk(fileIndex, _chunkIndex, offset, data) {
      const state = openFiles.get(fileIndex);
      if (!state || state.closed) return Promise.reject(new Error("Destination file closed"));
      const run = state.chain.then(() =>
        state.writable.write({ type: "write", position: Number(offset), data })
      );
      state.chain = run.catch(() => {});
      return run;
    },
    async finishFile(fileIndex, entry) {
      const state = openFiles.get(fileIndex);
      if (!state) throw new Error("Destination file not opened");
      await state.chain;
      state.closed = true;
      await state.writable.close();
      openFiles.delete(fileIndex);
      return { path: entry.path, savedName: state.name, size: Number(entry.size) };
    },
    async abortFile(fileIndex) {
      const state = openFiles.get(fileIndex);
      if (!state) return;
      openFiles.delete(fileIndex);
      state.closed = true;
      try { await state.chain; } catch { /* ignore write errors on abort */ }
      try { await state.writable.abort(); } catch { /* ignore */ }
      try { await state.dir.removeEntry(state.name); } catch { /* ignore */ }
    },
  };
}

export async function readSourceSlice(source, offset, length) {
  if (length === 0) return new Uint8Array(0);
  const start = Number(offset);
  const end = start + length;
  if (source instanceof Uint8Array) {
    return source.subarray(start, end);
  }
  const slice = source.slice(start, end);
  if (slice instanceof Uint8Array) return slice;
  if (slice instanceof ArrayBuffer) return new Uint8Array(slice);
  return new Uint8Array(await slice.arrayBuffer());
}

export function triggerBrowserDownload(blob, relPath) {
  const name = relPath.split("/").pop() || "download";
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export async function collectDropSources(dataTransfer) {
  const sources = [];
  const items = Array.from(dataTransfer?.items ?? []);
  const entries = items.map((item) => item.webkitGetAsEntry?.()).filter(Boolean);
  if (entries.length) {
    async function walkEntry(entry, prefix) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        sources.push({ path: rel, file });
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        for (;;) {
          const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
          if (!batch.length) break;
          for (const child of batch) await walkEntry(child, rel);
        }
      }
    }
    for (const entry of entries) await walkEntry(entry, "");
    return sources;
  }
  for (const file of Array.from(dataTransfer?.files ?? [])) {
    sources.push({ path: file.webkitRelativePath || file.name, file });
  }
  return sources;
}

export class FileshareClient {
  constructor(identity, {
    rendezvousUrl,
    rendezvousUrls,
    name = "FileShare Web",
    agent = "fileshare-web/2",
    rtc = true,
    chunkSize = DEFAULT_CHUNK_SIZE,
    maxInflight = MAX_INFLIGHT,
    requestTimeoutMs = REQUEST_TIMEOUT_MS,
    idleTimeoutMs = IDLE_TIMEOUT_MS,
    keepaliveMs = KEEPALIVE_MS,
    tickMs = TICK_MS,
    rendezvousFactory,
  } = {}) {
    this.identity = identity;
    this.peer = peerId(identity.publicKey);
    this.name = name;
    this.agent = agent;
    this.chunkSize = chunkSize;
    this.maxInflight = maxInflight;
    this.requestTimeoutMs = requestTimeoutMs;
    this.idleTimeoutMs = idleTimeoutMs;
    this.keepaliveMs = keepaliveMs;
    this.listeners = new Set();
    this.codes = new Map();
    this.peers = new Map();
    this.sessions = new Map();
    this.transfers = new Map();
    this.dialing = new Map();
    this.nextSessionId = 0;
    this.closed = false;

    // One server (`rendezvousUrl`) or several (`rendezvousUrls`, in order of
    // preference) used together with failover.
    const urls = rendezvousUrls?.length ? rendezvousUrls : rendezvousUrl ? [rendezvousUrl] : [];
    if (urls.length > 0) {
      const create = rendezvousFactory ?? ((url, id, opts) => new Rendezvous(url, id, opts));
      const opts = {
        rtc,
        link: (stream, hintPeer) => this.acceptLink(stream, hintPeer),
        disconnected: () => {
          this.emit({ type: "rendezvous", online: false });
        },
      };
      this.rendezvous = urls.length === 1
        ? create(urls[0], identity, opts)
        : new RendezvousPool(urls, identity, opts, create);
    }

    this.tickTimer = setInterval(() => this.#tick(), tickMs);
    this.tickTimer.unref?.();
  }

  on(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  emit(event) {
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch { /* UI listener errors must not crash protocol loops */ }
    }
  }

  async connect() {
    if (!this.rendezvous) throw new Error("No rendezvous URL configured");
    await this.rendezvous.connect();
    await this.rendezvous.publish();
    this.emit({
      type: "rendezvous",
      online: true,
      peer: this.peer,
      fingerprint: fingerprint(this.identity.publicKey),
      limits: this.rendezvous.limits,
      addresses: this.rendezvous.addresses,
    });
  }

  async createCode(ttlMs = 10 * 60_000, previousNameplate) {
    await this.connect();
    const nameplate = await this.rendezvous.claim(previousNameplate);
    if (previousNameplate && previousNameplate !== nameplate) {
      this.codes.delete(previousNameplate);
    }
    const pick = random(3);
    const secret = Array.from(pick, (i) => words[i]).join("-");
    const code = `${nameplate}-${secret}`;
    const slot = { nameplate, secret, code, failures: 0, expiresAt: Date.now() + ttlMs };
    this.codes.set(nameplate, slot);
    await this.rendezvous.publish();
    return slot;
  }

  revokeCode(nameplate) {
    this.codes.delete(nameplate);
    this.rendezvous?.release?.(nameplate);
  }

  async pairWithCode(rawCode) {
    if (!this.rendezvous) throw new Error("No rendezvous URL configured");
    const parsed = parseCode(rawCode);
    await this.connect();
    const records = await this.rendezvous.lookupNameplate(parsed.nameplate);
    if (!records.length) throw new Error("Pairing code was not found or has expired");
    let lastError = new Error("Peer has no compatible address");
    for (const rec of records) {
      const targetPeer = peerId(rec.peer);
      if (targetPeer === this.peer) continue;
      const routes = this.rendezvous.routes(targetPeer, rec.addresses);
      if (!routes.rtc && !routes.relay) continue;
      try {
        const stream = await this.rendezvous.dial(targetPeer, routes);
        const channel = await authenticate(stream, this.identity, {
          initiator: true,
          code: parsed,
          expect: rec.peer,
        });
        this.#rememberPeer(targetPeer, rec.peer, {
          name: rec.name ?? null,
          verified: true,
          addresses: rec.addresses,
        });
        this.#attachSession(channel);
        return targetPeer;
      } catch (error) {
        // The code was tried and refused: another try would only spend
        // one of the holder's few allowed guesses.
        if (error?.wrongCode) throw error;
        lastError = error;
      }
    }
    throw lastError;
  }

  async connectDirect(stream, { initiator, code, expect } = {}) {
    const channel = await authenticate(stream, this.identity, { initiator, code, expect });
    const targetPeer = peerId(channel.remote);
    this.#rememberPeer(targetPeer, channel.remote, { verified: Boolean(code || expect) });
    this.#attachSession(channel);
    return targetPeer;
  }

  async acceptLink(stream, hintPeer) {
    let usedNameplate;
    let usedSlot;
    try {
      const channel = await authenticate(stream, this.identity, {
        initiator: false,
        claimCode: (nameplate) => {
          const slot = this.codes.get(nameplate);
          if (!slot || slot.usedBy || Date.now() > slot.expiresAt) return undefined;
          usedNameplate = nameplate;
          usedSlot = slot;
          return slot;
        },
      });
      const remotePeer = peerId(channel.remote);
      if (usedSlot) {
        // A code pairs one device. A handshake that was already under way
        // when another device paired may only finish for that device.
        if (usedSlot.usedBy && usedSlot.usedBy !== remotePeer) {
          channel.close(new Error("Pairing code was already used"));
          usedNameplate = undefined;
          throw new Error("Pairing code was already used");
        }
        usedSlot.usedBy = remotePeer;
        this.revokeCode(usedNameplate);
        this.emit({ type: "codeUsed", nameplate: usedNameplate, peer: remotePeer });
      }
      this.#rememberPeer(remotePeer, channel.remote, {
        verified: Boolean(usedNameplate),
      });
      this.#attachSession(channel);
      if (this.rendezvous?.online) {
        this.rendezvous.lookup(remotePeer).then((recs) => {
          for (const rec of recs) {
            this.#rememberPeer(remotePeer, rec.peer, {
              name: rec.name ?? null,
              addresses: rec.addresses,
            });
          }
        }).catch(() => {});
      }
    } catch (error) {
      // Only a code that was tried and refused counts as a guess; dropped
      // or timed-out connections don't.
      if (usedNameplate && error?.wrongCode) {
        const slot = this.codes.get(usedNameplate);
        if (slot) {
          slot.failures += 1;
          if (slot.failures >= 3) {
            this.revokeCode(usedNameplate);
            this.emit({ type: "codeDisabled", nameplate: usedNameplate });
          }
        }
      }
      this.emit({ type: "warning", peer: hintPeer, message: error.message });
    }
  }

  async connectPeer(targetPeer) {
    if ((this.sessions.get(targetPeer)?.length ?? 0) > 0) return;
    if (!this.rendezvous) throw new Error("Peer session is disconnected");
    await this.rendezvous.connect();
    let entry = this.peers.get(targetPeer);
    const records = await this.rendezvous.lookup(targetPeer);
    for (const rec of records) {
      this.#rememberPeer(targetPeer, rec.peer, {
        name: rec.name ?? null,
        addresses: rec.addresses,
      });
    }
    entry = this.peers.get(targetPeer);
    const expect = entry?.peerBytes ?? peerBytes(targetPeer);
    const routes = this.rendezvous.routes(targetPeer, entry?.addresses ?? []);
    if (!routes.rtc && !routes.relay) {
      throw new Error("Peer is currently unreachable via rendezvous");
    }
    const stream = await this.rendezvous.dial(targetPeer, routes);
    const channel = await authenticate(stream, this.identity, {
      initiator: true,
      expect,
    });
    this.#attachSession(channel);
  }

  /** Sender side: remember which chunks went out, for progress. */
  #markSent(t, fi, index) {
    t.sentMarks ??= [];
    let m = t.sentMarks[fi];
    if (!m) {
      m = { marks: new Uint8Array(chunkCount(t.manifest.files[fi].size, t.manifest.chunkSize)), count: 0 };
      t.sentMarks[fi] = m;
    }
    if (m.marks[index]) return;
    m.marks[index] = 1;
    m.count += 1;
    const now = Date.now();
    if (!t.lastProgressAt || now - t.lastProgressAt > 250) {
      t.lastProgressAt = now;
      this.emit({ type: "transferUpdated", transfer: this.summary(t.id) });
    }
  }

  /** Sender: the receiver confirms chunks it verified and stored. */
  #onHave(sess, idBytes, fi, ranges) {
    const t = this.transfers.get(hex(idBytes));
    if (!t || t.peer !== sess.peer || t.role !== "Sender" || !(fi < t.manifest.files.length)) return;
    const n = chunkCount(t.manifest.files[fi].size, t.manifest.chunkSize);
    t.acked ??= [];
    const m = (t.acked[fi] ??= { marks: new Uint8Array(n), count: 0 });
    for (const r of ranges) {
      const start = Number(r.start);
      for (let i = start; i < Math.min(n, start + r.count); i++) {
        if (!m.marks[i]) {
          m.marks[i] = 1;
          m.count += 1;
        }
      }
    }
    t.acksSeen = true;
    const now = Date.now();
    if (!t.lastProgressAt || now - t.lastProgressAt > 250) {
      t.lastProgressAt = now;
      this.emit({ type: "transferUpdated", transfer: this.summary(t.id) });
    }
  }

  /**
   * The whole transfer as one bar, like a torrent client's: accepted files
   * end to end at their real size, in at most 512 cells. `done` is the
   * share of each cell's chunks verified (0..255); `flags` adds 1 = in
   * flight, 2 = sent but not confirmed, 8 = file failed.
   */
  transferMap(id) {
    const t = this.transfers.get(id);
    if (!t) return null;
    const files = t.accepted?.length ? t.accepted : t.manifest.files.map((_, i) => i);
    const cs = t.manifest.chunkSize;
    let total = 0;
    let chunks = 0;
    for (const fi of files) {
      total += Number(t.manifest.files[fi].size);
      chunks += chunkCount(t.manifest.files[fi].size, cs);
    }
    const n = Math.min(512, chunks);
    const have = new Array(n).fill(0);
    const weight = new Array(n).fill(0);
    const flags = new Array(n).fill(0);
    const spans = [];
    let off = 0;
    for (const fi of files) {
      const entry = t.manifest.files[fi];
      const size = Number(entry.size);
      spans.push({ index: fi, offset: off, size });
      if (n > 0 && total > 0) {
        const count = chunkCount(entry.size, cs);
        const failed = t.failed?.has(fi);
        const complete = !failed && (t.finished?.[fi] || (t.role === "Sender" && t.status === "Completed"));
        const marks = t.role === "Receiver" ? t.recvFiles?.[fi]?.done : (t.acksSeen ? t.acked?.[fi]?.marks : t.sentMarks?.[fi]?.marks);
        const sent = t.role === "Sender" && t.acksSeen ? t.sentMarks?.[fi]?.marks : null;
        for (let i = 0; i < count; i++) {
          const start = off + i * cs;
          const len = chunkLength(entry.size, cs, i);
          const done = complete || !!marks?.[i];
          let flag = failed ? 8 : 0;
          if (!done && t.role === "Receiver" && t.inflight.has(`${fi}:${i}`)) flag |= 1;
          if (!done && sent?.[i]) flag |= 2;
          const c0 = Math.floor((start * n) / total);
          const c1 = Math.min(n - 1, Math.floor(((start + Math.max(1, len) - 1) * n) / total));
          for (let c = c0; c <= c1; c++) {
            weight[c] += 1;
            if (done) have[c] += 1;
            flags[c] |= flag;
          }
        }
      }
      off += size;
    }
    return {
      total_bytes: total,
      chunk_size: cs,
      chunks,
      done: have.map((h, c) => (weight[c] ? Math.floor((h * 255) / weight[c]) : 0)),
      flags,
      files: spans,
      wire_bytes: 0,
      raw_bytes: 0,
      dedup_bytes: 0,
    };
  }

  /** Change our display name and tell everyone we are connected to. */
  setName(name) {
    this.name = name || null;
    const msg = { type: "Profile", name: this.name ? String(this.name).slice(0, 64) : null };
    for (const list of this.sessions.values()) {
      for (const sess of list) sess.enqueue(msg, true);
    }
  }

  #rememberPeer(peerKey, peerRaw, updates = {}) {
    const existing = this.peers.get(peerKey) ?? {
      peer: peerKey,
      peerBytes: peerRaw,
      name: null,
      verified: false,
      addresses: [],
    };
    if (updates.name && !existing.name) existing.name = updates.name;
    if (updates.verified) existing.verified = true;
    if (Array.isArray(updates.addresses)) {
      for (const addr of updates.addresses) {
        if (!existing.addresses.includes(addr)) existing.addresses.push(addr);
      }
      if (existing.addresses.length > 32) existing.addresses.length = 32;
    }
    this.peers.set(peerKey, existing);
    return existing;
  }

  #attachSession(channel) {
    if (this.closed) {
      channel.close();
      return;
    }
    const peerKey = peerId(channel.remote);
    const sid = ++this.nextSessionId;
    const sess = {
      id: sid,
      peer: peerKey,
      remote: channel.remote,
      info: channel.info || "Direct",
      channel,
      ctlQueue: [],
      dataQueue: [],
      draining: false,
      closed: false,
      lastRx: Date.now(),
      pingSeq: 0n,
      pingTimer: null,
      enqueue: (msg, priority = false) => {
        if (sess.closed) return;
        (priority ? sess.ctlQueue : sess.dataQueue).push(msg);
        if (!sess.draining) this.#drainSession(sess);
      },
      close: (err) => {
        if (sess.closed) return;
        sess.closed = true;
        clearInterval(sess.pingTimer);
        channel.close(err);
      },
    };

    const list = this.sessions.get(peerKey) ?? [];
    if (list.length >= 4) {
      const oldest = list.shift();
      oldest?.close(new Error("Replaced by newer session"));
    }
    list.push(sess);
    this.sessions.set(peerKey, list);

    this.emit({
      type: "sessionUp",
      peer: peerKey,
      info: sess.info,
      fingerprint: fingerprint(channel.remote),
      sas: sas(this.identity.publicKey, channel.remote),
    });

    sess.enqueue({
      type: "Hello",
      version: PROTOCOL_VERSION,
      agent: this.agent,
      features: ["resume", "pause", "file-failed", "profile", "have", "cdc"],
    }, true);
    // Our name goes only to authenticated peers, inside the session.
    sess.enqueue({ type: "Profile", name: this.name ? String(this.name).slice(0, 64) : null }, true);

    for (const transfer of this.transfers.values()) {
      if (transfer.peer !== peerKey) continue;
      for (const msg of this.#sessionUpMessages(transfer)) {
        sess.enqueue(msg, true);
      }
      transfer.notifyPending = false;
    }

    sess.pingTimer = setInterval(() => {
      if (sess.closed) return;
      if (Date.now() - sess.lastRx > this.idleTimeoutMs) {
        sess.close(new Error("Session idle timeout"));
        return;
      }
      sess.pingSeq += 1n;
      sess.enqueue({ type: "Ping", n: sess.pingSeq }, true);
    }, Math.min(this.keepaliveMs, Math.max(1000, Math.floor(this.idleTimeoutMs / 3))));
    sess.pingTimer.unref?.();

    this.#readLoop(sess);
  }

  async #drainSession(sess) {
    sess.draining = true;
    try {
      while (!sess.closed) {
        const msg = sess.ctlQueue.shift() ?? sess.dataQueue.shift();
        if (!msg) break;
        const encoded = encodeMessage(msg);
        await sess.channel.send(encoded);
      }
    } catch (error) {
      sess.close(error);
    } finally {
      sess.draining = false;
      if (!sess.closed && (sess.ctlQueue.length || sess.dataQueue.length)) {
        this.#drainSession(sess);
      }
    }
  }

  async #readLoop(sess) {
    let reason = "closed";
    try {
      while (!sess.closed && !this.closed) {
        const bytes = await sess.channel.recv();
        sess.lastRx = Date.now();
        const msg = decodeMessage(bytes);
        this.#onMessage(sess, msg);
      }
    } catch (error) {
      reason = error?.message || "session closed";
    } finally {
      sess.close();
      const list = this.sessions.get(sess.peer);
      if (list) {
        const next = list.filter((item) => item.id !== sess.id);
        if (next.length) this.sessions.set(sess.peer, next);
        else this.sessions.delete(sess.peer);
      }
      for (const transfer of this.transfers.values()) {
        if (transfer.peer !== sess.peer) continue;
        for (const [key, entry] of transfer.inflight.entries()) {
          if (entry.sid === sess.id) transfer.inflight.delete(key);
        }
        for (const [fileIndex, entry] of transfer.hashInflight.entries()) {
          if (entry.sid === sess.id) transfer.hashInflight.delete(fileIndex);
        }
      }
      this.emit({ type: "sessionDown", peer: sess.peer, reason });
      this.#pumpPeer(sess.peer);
    }
  }

  #sendToPeer(peerKey, msg, priority = true) {
    const sess = this.sessions.get(peerKey)?.[0];
    if (!sess) return false;
    sess.enqueue(msg, priority);
    return true;
  }

  #sendAll(peerKey, msg, priority = true) {
    const list = this.sessions.get(peerKey) ?? [];
    for (const sess of list) sess.enqueue(msg, priority);
    return list.length > 0;
  }

  #sessionUpMessages(t) {
    const out = [];
    if (t.status === "Offered" && t.role === "Sender") {
      out.push({ type: "Offer", manifest: t.signed });
    } else if (t.status === "Active") {
      out.push({
        type: "Resume",
        id: t.idBytes,
        role: { type: t.role },
        digest: t.digest,
        paused: t.pausedLocal,
      });
      if (t.role === "Receiver") {
        out.push({ type: "OfferReply", id: t.idBytes, reply: { type: "Accept", files: t.accepted } });
      }
    } else if (t.status === "AwaitingDecision" && t.role === "Receiver") {
      out.push({ type: "OfferReply", id: t.idBytes, reply: { type: "Pending" } });
    } else if (t.status === "Cancelled" && t.byLocal && t.notifyPending) {
      out.push({ type: "Control", id: t.idBytes, control: { type: "Cancel", reason: t.reason ?? "cancelled" } });
    } else if (t.status === "Rejected" && t.role === "Receiver" && t.notifyPending) {
      out.push({ type: "OfferReply", id: t.idBytes, reply: { type: "Reject", reason: t.reason ?? "rejected" } });
    } else if (t.status === "Completed" && t.role === "Receiver" && t.notifyPending) {
      out.push({ type: "Done", id: t.idBytes });
    }
    return out;
  }

  async sendFiles(peerKey, sources, { message = null, chunkSize = this.chunkSize, onHashProgress } = {}) {
    if (!Array.isArray(sources) || !sources.length) throw new Error("Select at least one file");
    if (chunkSize < 4096 || chunkSize > MAX_CHUNK) throw new Error("Invalid chunk size");
    const recipientBytes = peerBytes(peerKey);
    const idBytes = random(16);
    const files = [];
    const hashes = [];
    const sourceMap = [];

    let totalBytes = 0;
    for (const item of sources) totalBytes += Number(item.file.size ?? item.file.length ?? 0);
    let hashedBytes = 0;

    for (const item of sources) {
      const sizeNum = Number(item.file.size ?? item.file.length ?? 0);
      const size = BigInt(sizeNum);
      const count = chunkCount(size, chunkSize);
      const fileHashes = [];
      for (let i = 0; i < count; i++) {
        const off = i * chunkSize;
        const len = chunkLength(size, chunkSize, i);
        const slice = await readSourceSlice(item.file, off, len);
        if (slice.length !== len) throw new Error(`File changed while preparing offer: ${item.path}`);
        fileHashes.push(chunkHash(slice));
        hashedBytes += len;
        onHashProgress?.(hashedBytes, totalBytes);
      }
      const root = fileRoot(chunkSize, size, fileHashes);
      files.push({
        path: item.path,
        size,
        root,
        mode: null,
        mtime: item.file.lastModified ? BigInt(Math.floor(item.file.lastModified / 1000)) : null,
        mime: item.file.type ? String(item.file.type).slice(0, 255) : null,
      });
      hashes.push(fileHashes);
      sourceMap.push(item.file);
    }

    const manifest = checkedManifest({
      version: PROTOCOL_VERSION,
      id: idBytes,
      sender: this.identity.publicKey,
      recipient: recipientBytes,
      createdAt: BigInt(Math.floor(Date.now() / 1000)),
      chunkSize,
      files,
      message: message ? String(message).slice(0, 4096) : null,
    });
    const signed = await signManifest(manifest, this.identity);
    const id = hex(idBytes);
    const transfer = {
      id,
      idBytes,
      role: "Sender",
      peer: peerKey,
      manifest,
      signed,
      digest: manifestDigest(signed),
      status: "Offered",
      pausedLocal: false,
      pausedRemote: false,
      accepted: [],
      finished: new Array(manifest.files.length).fill(false),
      sources: sourceMap,
      senderHashes: hashes,
      inflight: new Map(),
      hashInflight: new Map(),
      notifyPending: false,
      byLocal: false,
      reason: null,
      createdAt: Date.now(),
      servingQueue: Promise.resolve(),
      servingCount: 0,
    };
    this.transfers.set(id, transfer);
    this.#sendToPeer(peerKey, { type: "Offer", manifest: signed }, true);
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
    return id;
  }

  async acceptTransfer(id, { files = null, sink } = {}) {
    const t = this.transfers.get(id);
    if (!t || t.role !== "Receiver" || t.status !== "AwaitingDecision") {
      throw new Error("Transfer is not awaiting acceptance");
    }
    const n = t.manifest.files.length;
    const picked = Array.from(new Set(
      (files ?? Array.from({ length: n }, (_, i) => i)).filter((idx) => Number.isInteger(idx) && idx >= 0 && idx < n)
    )).sort((a, b) => a - b);
    if (!picked.length) throw new Error("No files selected");

    t.sink = sink ?? createMemorySink();
    t.accepted = picked;
    t.status = "Active";
    t.recvFiles = new Array(n).fill(null);

    const isCdc = t.manifest.version === 3;
    for (const fi of picked) {
      const entry = t.manifest.files[fi];
      if (isCdc) {
        let verifiedHashes = null;
        if (entry.size === 0n) {
          if (!equal(cdcFileRoot([]), entry.root)) {
            throw new Error(`Empty CDC file root mismatch for ${entry.path}`);
          }
          verifiedHashes = [];
        }
        t.recvFiles[fi] = {
          isCdc: true,
          count: 0,
          hashes: verifiedHashes,
          offsets: verifiedHashes ? [] : null,
          lens: verifiedHashes ? new Uint32Array(0) : null,
          partialHashes: [],
          partialChunks: [],
          partialChunkBytes: 0n,
          done: new Uint8Array(0),
          doneCount: 0,
          doneBytes: 0,
          savedDone: null,
          opened: false,
          finalizing: false,
        };
      } else {
        const count = chunkCount(entry.size, t.manifest.chunkSize);
        let verifiedHashes = null;
        if (count === 0) {
          const emptyRoot = fileRoot(t.manifest.chunkSize, 0n, []);
          if (!equal(emptyRoot, entry.root)) {
            throw new Error(`Empty file root mismatch for ${entry.path}`);
          }
          verifiedHashes = [];
        }
        t.recvFiles[fi] = {
          isCdc: false,
          count,
          hashes: verifiedHashes,
          offsets: null,
          lens: null,
          partialHashes: [],
          partialChunks: [],
          partialChunkBytes: 0n,
          done: new Uint8Array(count),
          doneCount: 0,
          doneBytes: 0,
          savedDone: null,
          opened: false,
          finalizing: false,
        };
      }
    }

    this.#sendToPeer(t.peer, {
      type: "OfferReply",
      id: t.idBytes,
      reply: { type: "Accept", files: picked },
    }, true);

    await this.#finishEmptyFiles(t);
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
    this.#pumpPeer(t.peer);
  }

  /**
   * Bring back a download that was in progress when the page went away
   * (crash, reload, closed tab). `done[fi]` marks the chunks the sink
   * already holds. The offer is verified again exactly as when it first
   * arrived. Once a session to the sender is up, both sides resume.
   */
  async restoreReceiver({ peer, signed, accepted, done = {}, finished = [], failed = [], createdAt }, sink) {
    let manifest = decodeManifest(signed.bytes);
    const remote = peerBytes(peer);
    if (!equal(manifest.sender, remote)
        || !(await verify(remote, signed.sig, concat(utf8("fileshare v2 manifest\0"), signed.bytes)))) {
      throw new Error("Saved offer does not verify");
    }
    if (manifest.recipient && !equal(manifest.recipient, this.identity.publicKey)) {
      throw new Error("Saved offer is for another device");
    }
    manifest = checkedManifest(manifest);
    const id = hex(manifest.id);
    if (this.transfers.has(id)) return id;
    const n = manifest.files.length;
    const picked = Array.from(new Set(accepted.filter((i) => Number.isInteger(i) && i >= 0 && i < n))).sort((a, b) => a - b);
    if (!picked.length) throw new Error("Saved transfer has no files");
    this.#rememberPeer(peer, remote);
    const t = {
      id,
      idBytes: manifest.id,
      role: "Receiver",
      peer,
      manifest,
      signed,
      digest: manifestDigest(signed),
      status: "Active",
      pausedLocal: false,
      pausedRemote: false,
      accepted: picked,
      finished: new Array(n).fill(false),
      failed: new Map(failed.filter(([fi]) => picked.includes(fi))),
      recvFiles: new Array(n).fill(null),
      inflight: new Map(),
      hashInflight: new Map(),
      notifyPending: false,
      byLocal: false,
      reason: null,
      createdAt: createdAt ?? Date.now(),
      sink,
    };
    for (const fi of finished) if (picked.includes(fi)) t.finished[fi] = true;
    const isCdc = manifest.version === 3;
    for (const fi of picked) {
      const entry = manifest.files[fi];
      const have = done[fi];
      if (isCdc) {
        const empty = entry.size === 0n;
        if (empty && !equal(cdcFileRoot([]), entry.root)) {
          throw new Error(`Empty CDC file root mismatch for ${entry.path}`);
        }
        t.recvFiles[fi] = {
          isCdc: true,
          count: 0,
          hashes: empty ? [] : null,
          offsets: empty ? [] : null,
          lens: empty ? new Uint32Array(0) : null,
          partialHashes: [],
          partialChunks: [],
          partialChunkBytes: 0n,
          done: new Uint8Array(0),
          doneCount: 0,
          doneBytes: 0,
          savedDone: !t.finished[fi] && have ? have : null,
          opened: Boolean(!t.finished[fi] && have && Object.values(have).some(Boolean)),
          finalizing: false,
        };
      } else {
        const count = chunkCount(entry.size, manifest.chunkSize);
        const marks = new Uint8Array(count);
        if (have && !t.finished[fi]) for (let i = 0; i < count; i++) marks[i] = have[i] ? 1 : 0;
        t.recvFiles[fi] = {
          isCdc: false,
          count,
          // Hashes are fetched again and checked against the signed root.
          hashes: count === 0 ? [] : null,
          offsets: null,
          lens: null,
          partialHashes: [],
          partialChunks: [],
          partialChunkBytes: 0n,
          done: marks,
          doneCount: marks.reduce((a, b) => a + b, 0),
          doneBytes: 0,
          savedDone: null,
          opened: marks.some(Boolean),
          finalizing: false,
        };
      }
    }
    this.transfers.set(id, t);
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
    await this.#finishEmptyFiles(t);
    this.#pumpPeer(peer);
    return id;
  }

  rejectTransfer(id, reason = "declined") {
    const t = this.transfers.get(id);
    if (!t || t.role !== "Receiver" || t.status !== "AwaitingDecision") {
      throw new Error("Transfer is not awaiting acceptance");
    }
    t.status = "Rejected";
    t.reason = reason;
    const sent = this.#sendToPeer(t.peer, {
      type: "OfferReply",
      id: t.idBytes,
      reply: { type: "Reject", reason },
    }, true);
    t.notifyPending = !sent;
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
  }

  pauseTransfer(id) {
    return this.#setPaused(id, true);
  }

  resumeTransfer(id) {
    return this.#setPaused(id, false);
  }

  #setPaused(id, paused) {
    const t = this.transfers.get(id);
    if (!t || this.#isTerminal(t)) throw new Error("Transfer already finished");
    t.pausedLocal = paused;
    t.inflight.clear();
    t.hashInflight.clear();
    this.#sendToPeer(t.peer, {
      type: "Control",
      id: t.idBytes,
      control: { type: paused ? "Pause" : "Resume" },
    }, true);
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
    this.#pumpPeer(t.peer);
  }

  /**
   * Restart a failed transfer (e.g. after the user picked a missing file
   * again or a hash list did not match). Files that finished stay finished.
   */
  retryTransfer(id) {
    const t = this.transfers.get(id);
    if (!t || t.status !== "Failed") throw new Error("Only failed transfers can be retried");
    t.status = t.accepted?.length ? "Active" : "Offered";
    t.reason = null;
    t.failed = new Map();
    t.inflight.clear();
    t.hashInflight.clear();
    for (const fi of t.accepted ?? []) {
      const rf = t.recvFiles?.[fi];
      if (!rf || t.finished[fi] || rf.opened) continue;
      // The partial file was discarded when it failed: fetch it again.
      rf.hashes = rf.count === 0 && !rf.isCdc ? [] : null;
      rf.partialHashes = [];
      rf.partialChunks = [];
      rf.partialChunkBytes = 0n;
      if (rf.isCdc) {
        rf.offsets = null;
        rf.lens = null;
        rf.done = new Uint8Array(0);
        rf.savedDone = null;
      } else {
        rf.done = new Uint8Array(rf.count);
      }
      rf.doneCount = 0;
      rf.doneBytes = 0;
    }
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
    this.#pumpPeer(t.peer);
  }

  async cancelTransfer(id, reason = "cancelled") {
    const t = this.transfers.get(id);
    if (!t || this.#isTerminal(t)) return;
    t.status = "Cancelled";
    t.byLocal = true;
    t.reason = reason;
    await this.#cleanupReceiver(t);
    const sent = this.#sendToPeer(t.peer, {
      type: "Control",
      id: t.idBytes,
      control: { type: "Cancel", reason },
    }, true);
    t.notifyPending = !sent;
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
  }

  #isTerminal(t) {
    return ["Completed", "Cancelled", "Rejected", "Failed"].includes(t.status);
  }

  async #cleanupReceiver(t) {
    t.inflight.clear();
    t.hashInflight.clear();
    if (t.role === "Receiver" && t.sink?.abortFile) {
      for (const fi of t.accepted) {
        const rf = t.recvFiles?.[fi];
        if (rf?.writeChain) await rf.writeChain.catch(() => {});
        if (rf?.opened && !t.finished[fi]) {
          await t.sink.abortFile(fi, t.manifest.files[fi]);
          rf.opened = false;
        }
      }
    }
  }

  summary(id) {
    const t = this.transfers.get(id);
    if (!t) return null;
    const peerEntry = this.peers.get(t.peer);
    const acceptedSet = new Set(t.accepted);
    let bytesTotal = 0;
    let bytesDone = 0;
    const files = t.manifest.files.map((entry, idx) => {
      const size = Number(entry.size);
      const accepted = t.status === "AwaitingDecision" || t.status === "Offered" || acceptedSet.has(idx);
      const failed = t.failed?.get(idx) ?? null;
      let fileDone = 0;
      if (failed) {
        fileDone = 0;
      } else if (t.finished[idx] || (t.role === "Sender" && t.status === "Completed" && accepted)) {
        fileDone = size;
      } else if (t.role === "Sender" && (t.acksSeen ? t.acked?.[idx] : t.sentMarks?.[idx])) {
        const m = t.acksSeen ? t.acked[idx] : t.sentMarks[idx];
        const cs = t.manifest.chunkSize;
        fileDone = m.count * cs;
        if (size > 0 && m.marks[m.marks.length - 1]) {
          fileDone = fileDone - cs + chunkLength(entry.size, cs, m.marks.length - 1);
        }
        fileDone = Math.min(size, fileDone);
      } else if (t.role === "Receiver" && t.recvFiles?.[idx]) {
        const rf = t.recvFiles[idx];
        if (rf.isCdc) {
          fileDone = Math.min(size, rf.doneBytes ?? 0);
        } else {
          const cs = t.manifest.chunkSize;
          fileDone = rf.doneCount * cs;
          if (size > 0 && rf.done[rf.count - 1]) {
            const lastLen = chunkLength(entry.size, cs, rf.count - 1);
            fileDone = fileDone - cs + lastLen;
          }
          fileDone = Math.min(size, fileDone);
        }
      }
      if (accepted && !failed) {
        bytesTotal += size;
        bytesDone += fileDone;
      }
      return {
        index: idx,
        path: entry.path,
        size,
        accepted,
        bytesDone: fileDone,
        complete: !failed && Boolean(t.finished[idx] || (t.role === "Sender" && t.status === "Completed" && accepted)),
        failed,
      };
    });
    if (t.status === "Completed") bytesDone = bytesTotal;
    return {
      id: t.id,
      role: t.role,
      peer: t.peer,
      peerName: peerEntry?.name ?? null,
      peerFingerprint: fingerprint(peerEntry?.peerBytes ?? peerBytes(t.peer)),
      sas: sas(this.identity.publicKey, peerEntry?.peerBytes ?? peerBytes(t.peer)),
      status: t.status,
      pausedLocal: t.pausedLocal,
      pausedRemote: t.pausedRemote,
      reason: t.reason,
      message: t.manifest.message,
      files,
      bytesTotal,
      bytesDone,
      paths: (this.sessions.get(t.peer) ?? []).map((s) => s.info),
    };
  }

  #onMessage(sess, msg) {
    switch (msg.type) {
      case "Hello":
        if (msg.version !== PROTOCOL_VERSION) {
          throw new Error(`Unsupported protocol version ${msg.version}`);
        }
        sess.features = new Set(msg.features);
        break;
      case "Have":
        this.#onHave(sess, msg.id, msg.file, msg.ranges);
        break;
      case "Profile": {
        const name = String(msg.name ?? "").replace(/[\u0000-\u001f\u007f-\u009f]/g, "").trim().slice(0, 64);
        if (!name) break;
        const p = this.#rememberPeer(sess.peer, sess.remote);
        if (!p.nickname && p.name !== name) {
          p.name = name;
          this.emit({ type: "peerUpdated", peer: sess.peer, name });
        }
        break;
      }
      case "Ping":
        sess.enqueue({ type: "Pong", n: msg.n }, true);
        break;
      case "Pong":
        break;
      case "Offer":
        this.#onOffer(sess, msg.manifest).catch((err) => {
          this.emit({ type: "warning", peer: sess.peer, message: err.message });
          sess.close(err);
        });
        break;
      case "OfferReply":
        this.#onOfferReply(sess, msg.id, msg.reply);
        break;
      case "GetHashes":
        this.#onGetHashes(sess, msg.id, msg.file, msg.start, msg.count);
        break;
      case "Hashes":
        this.#onHashes(sess, msg.id, msg.file, msg.start, msg.hashes);
        break;
      case "ChunkMap":
        this.#onChunkMap(sess, msg.id, msg.file, msg.start, msg.chunks);
        break;
      case "Request":
        this.#onRequest(sess, msg.id, msg.file, msg.ranges);
        break;
      case "Chunk":
        this.#onChunk(sess, msg.id, msg.file, msg.index, msg.data);
        break;
      case "Control":
        this.#onControl(sess, msg.id, msg.control);
        break;
      case "Resume":
        this.#onResume(sess, msg.id, msg.role, msg.digest, msg.paused);
        break;
      case "Done":
        this.#onDone(sess, msg.id);
        break;
      case "Error":
        this.#onError(sess, msg.id, msg.code, msg.message);
        break;
      case "FileFailed":
        this.#onFileFailed(sess, msg.id, msg.file, msg.reason);
        break;
    }
  }

  async #onOffer(sess, signed) {
    let manifest = decodeManifest(signed.bytes);
    if (!equal(manifest.sender, sess.remote)
        || !(await verify(sess.remote, signed.sig, concat(utf8("fileshare v2 manifest\0"), signed.bytes)))) {
      throw new Error("Offer signature does not match authenticated peer");
    }
    const id = hex(manifest.id);
    const existing = this.transfers.get(id);
    if (existing) {
      if (existing.peer !== sess.peer) return;
      const reply = this.#resentOfferReply(existing);
      if (reply) sess.enqueue(reply, true);
      return;
    }
    if (manifest.recipient && !equal(manifest.recipient, this.identity.publicKey)) {
      sess.enqueue({
        type: "OfferReply",
        id: manifest.id,
        reply: { type: "Reject", reason: "offer addressed to another device" },
      }, true);
      return;
    }
    manifest = checkedManifest(manifest);
    const pendingCount = Array.from(this.transfers.values())
      .filter((t) => t.peer === sess.peer && t.status === "AwaitingDecision").length;
    if (pendingCount >= MAX_PENDING_OFFERS_PER_PEER) {
      sess.enqueue({
        type: "OfferReply",
        id: manifest.id,
        reply: { type: "Reject", reason: "too many pending offers" },
      }, true);
      return;
    }

    const transfer = {
      id,
      idBytes: manifest.id,
      role: "Receiver",
      peer: sess.peer,
      manifest,
      signed,
      digest: manifestDigest(signed),
      status: "AwaitingDecision",
      pausedLocal: false,
      pausedRemote: false,
      accepted: [],
      finished: new Array(manifest.files.length).fill(false),
      recvFiles: [],
      inflight: new Map(),
      hashInflight: new Map(),
      notifyPending: false,
      byLocal: false,
      reason: null,
      createdAt: Date.now(),
    };
    this.transfers.set(id, transfer);
    sess.enqueue({ type: "OfferReply", id: manifest.id, reply: { type: "Pending" } }, true);
    const summary = this.summary(id);
    this.emit({ type: "offerReceived", transfer: summary });
    this.emit({ type: "transferUpdated", transfer: summary });
  }

  #resentOfferReply(t) {
    if (t.status === "AwaitingDecision") return { type: "OfferReply", id: t.idBytes, reply: { type: "Pending" } };
    if (t.status === "Active") return { type: "OfferReply", id: t.idBytes, reply: { type: "Accept", files: t.accepted } };
    if (t.status === "Completed") return { type: "Done", id: t.idBytes };
    if (t.status === "Rejected") {
      return { type: "OfferReply", id: t.idBytes, reply: { type: "Reject", reason: t.reason ?? "rejected" } };
    }
    if (t.status === "Cancelled" || t.status === "Failed") {
      return { type: "Control", id: t.idBytes, control: { type: "Cancel", reason: t.reason ?? "cancelled" } };
    }
    return null;
  }

  #onOfferReply(sess, idBytes, reply) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer || t.role !== "Sender" || t.status !== "Offered") return;
    if (reply.type === "Pending") {
      this.emit({ type: "transferUpdated", transfer: this.summary(id) });
      return;
    }
    if (reply.type === "Accept") {
      const n = t.manifest.files.length;
      t.accepted = Array.from(new Set(reply.files.filter((f) => f < n))).sort((a, b) => a - b);
      t.status = "Active";
    } else if (reply.type === "Reject") {
      t.status = "Rejected";
      t.reason = reply.reason;
    }
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
  }

  #onGetHashes(sess, idBytes, fileIndex, start, count) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer) {
      sess.enqueue({
        type: "Error",
        id: idBytes,
        code: { type: "UnknownTransfer" },
        message: "unknown transfer",
      }, true);
      return;
    }
    if (t.role !== "Sender" || (t.status !== "Active" && t.status !== "Offered")) return;
    const hs = t.senderHashes?.[fileIndex];
    if (!hs) return;
    const s = Math.min(Number(start), hs.length);
    const e = Math.min(s + Math.min(count, MAX_HASHES), hs.length);
    sess.enqueue({
      type: "Hashes",
      id: idBytes,
      file: fileIndex,
      start: BigInt(s),
      hashes: hs.slice(s, e),
    }, true);
  }

  #onHashes(sess, idBytes, fileIndex, start, hashes) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer || t.role !== "Receiver" || t.status !== "Active") return;
    const rf = t.recvFiles?.[fileIndex];
    if (!rf) return;
    t.hashInflight.delete(fileIndex);
    if (rf.hashes || Number(start) !== rf.partialHashes.length) return;
    if (rf.partialHashes.length + hashes.length > rf.count) {
      rf.partialHashes = [];
      this.#failTransfer(id, "Sender sent too many chunk hashes");
      return;
    }
    rf.partialHashes.push(...hashes);
    if (rf.partialHashes.length === rf.count) {
      const entry = t.manifest.files[fileIndex];
      const list = rf.partialHashes;
      rf.partialHashes = [];
      if (!equal(fileRoot(t.manifest.chunkSize, entry.size, list), entry.root)) {
        this.#failTransfer(id, `Chunk hash list for ${entry.path} does not match manifest`);
        return;
      }
      rf.hashes = list;
      // A restored download may already hold every chunk.
      if (rf.doneCount === rf.count) {
        this.#finishReadyFiles(t).catch((error) => this.#failTransfer(id, error?.message || "Could not save file"));
      }
    }
    this.#pumpPeer(sess.peer);
  }

  #onChunkMap(sess, idBytes, fileIndex, start, chunks) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer || t.role !== "Receiver" || t.status !== "Active") return;
    const rf = t.recvFiles?.[fileIndex];
    if (!rf || !rf.isCdc) return;
    t.hashInflight.delete(fileIndex);
    if (rf.hashes || Number(start) !== rf.partialChunks.length) return;
    const entry = t.manifest.files[fileIndex];
    if (!chunks.length && rf.partialChunkBytes < entry.size) {
      rf.partialChunks = [];
      rf.partialChunkBytes = 0n;
      this.#failTransfer(id, `Sender sent incomplete CDC chunk map for ${entry.path}`);
      return;
    }
    let nextBytes = rf.partialChunkBytes;
    for (const [len] of chunks) {
      if (len < 1 || len > MAX_CHUNK) {
        this.#failTransfer(id, `Invalid CDC chunk length for ${entry.path}`);
        return;
      }
      nextBytes += BigInt(len);
    }
    if (nextBytes > entry.size) {
      rf.partialChunks = [];
      rf.partialChunkBytes = 0n;
      this.#failTransfer(id, `CDC chunk map exceeds file size for ${entry.path}`);
      return;
    }
    rf.partialChunkBytes = nextBytes;
    rf.partialChunks.push(...chunks);
    if (rf.partialChunkBytes === entry.size) {
      const pairs = rf.partialChunks;
      rf.partialChunks = [];
      rf.partialChunkBytes = 0n;
      if (!equal(cdcFileRoot(pairs), entry.root)) {
        this.#failTransfer(id, `CDC chunk map for ${entry.path} does not match manifest`);
        return;
      }
      const n = pairs.length;
      const offsets = new Array(n);
      const lens = new Uint32Array(n);
      const hashes = new Array(n);
      let off = 0n;
      for (let i = 0; i < n; i++) {
        offsets[i] = off;
        lens[i] = pairs[i][0];
        hashes[i] = pairs[i][1];
        off += BigInt(pairs[i][0]);
      }
      const marks = new Uint8Array(n);
      let doneBytes = 0;
      if (rf.savedDone) {
        for (let i = 0; i < n; i++) {
          if (rf.savedDone[i]) {
            marks[i] = 1;
            doneBytes += lens[i];
          }
        }
        rf.savedDone = null;
      }
      rf.count = n;
      rf.offsets = offsets;
      rf.lens = lens;
      rf.hashes = hashes;
      rf.done = marks;
      rf.doneCount = marks.reduce((a, b) => a + b, 0);
      rf.doneBytes = doneBytes;
      if (rf.doneCount === rf.count) {
        this.#finishReadyFiles(t).catch((error) => this.#failTransfer(id, error?.message || "Could not save file"));
      }
    }
    this.#pumpPeer(sess.peer);
  }

  #onRequest(sess, idBytes, fileIndex, ranges) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer) {
      sess.enqueue({
        type: "Error",
        id: idBytes,
        code: { type: "UnknownTransfer" },
        message: "unknown transfer",
      }, true);
      return;
    }
    if (t.role !== "Sender" || t.status !== "Active" || t.pausedLocal || t.pausedRemote
        || !t.accepted.includes(fileIndex)) {
      return;
    }
    if (t.failed?.has(fileIndex)) {
      sess.enqueue({ type: "FileFailed", id: t.idBytes, file: fileIndex, reason: t.failed.get(fileIndex) }, true);
      return;
    }
    const cap = this.maxInflight * 4;
    let queuedNow = 0;
    for (const r of ranges) {
      const start = Number(r.start);
      for (let i = 0; i < r.count; i++) {
        if (t.servingCount >= cap || queuedNow >= cap) return;
        const index = start + i;
        if (index >= chunkCount(t.manifest.files[fileIndex].size, t.manifest.chunkSize)) return;
        t.servingCount += 1;
        queuedNow += 1;
        t.servingQueue = t.servingQueue.then(async () => {
          try {
            if (sess.closed || t.status !== "Active" || t.pausedLocal || t.pausedRemote) return;
            if (t.failed?.has(fileIndex)) return;
            const entry = t.manifest.files[fileIndex];
            const off = BigInt(index) * BigInt(t.manifest.chunkSize);
            const len = chunkLength(entry.size, t.manifest.chunkSize, index);
            const data = await readSourceSlice(t.sources[fileIndex], off, len);
            const expect = t.senderHashes[fileIndex][index];
            if (data.length !== len || !equal(chunkHash(data), expect)) {
              const reason = `${baseName(entry.path)} changed after it was sent`;
              this.#failFile(t, fileIndex, reason);
              sess.enqueue({ type: "FileFailed", id: t.idBytes, file: fileIndex, reason }, true);
              return;
            }
            sess.enqueue({
              type: "Chunk",
              id: t.idBytes,
              file: fileIndex,
              index: BigInt(index),
              data,
            }, false);
            this.#markSent(t, fileIndex, index);
          } catch (error) {
            // Browsers refuse to read a picked file that was changed, moved
            // or deleted since: give up on that file only.
            const name = baseName(t.manifest.files[fileIndex].path);
            const reason = `${name} can't be read any more${error?.message ? ` (${error.message})` : ""}`;
            this.#failFile(t, fileIndex, reason);
            sess.enqueue({ type: "FileFailed", id: t.idBytes, file: fileIndex, reason }, true);
          } finally {
            t.servingCount -= 1;
          }
        });
      }
    }
  }

  #onChunk(sess, idBytes, fileIndex, indexBig, data) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer || t.role !== "Receiver" || t.status !== "Active") return;
    if (!t.accepted.includes(fileIndex) || t.failed?.has(fileIndex)) return;
    const rf = t.recvFiles?.[fileIndex];
    if (!rf || !rf.hashes) return;
    const index = Number(indexBig);
    if (index < 0 || index >= rf.count) return;
    const key = `${fileIndex}:${index}`;
    if (rf.done[index]) {
      t.inflight.delete(key);
      return;
    }
    const entry = t.manifest.files[fileIndex];
    const expectLen = rf.isCdc ? rf.lens[index] : chunkLength(entry.size, t.manifest.chunkSize, index);
    if (data.length !== expectLen || !equal(chunkHash(data), rf.hashes[index])) {
      t.inflight.delete(key);
      this.emit({ type: "warning", id, peer: sess.peer, message: `Chunk ${index} of ${entry.path} failed BLAKE3 check` });
      this.#pumpPeer(sess.peer);
      return;
    }

    const offset = rf.isCdc ? rf.offsets[index] : BigInt(index) * BigInt(t.manifest.chunkSize);
    rf.writeChain = (rf.writeChain ?? Promise.resolve()).then(async () => {
      if (t.status !== "Active" || rf.done[index]) return;
      if (!rf.opened) {
        rf.opened = true;
        await t.sink.open(fileIndex, entry);
      }
      await t.sink.writeChunk(fileIndex, index, offset, data);
      rf.done[index] = 1;
      rf.doneCount += 1;
      rf.doneBytes = (rf.doneBytes ?? 0) + data.length;
      (t.unreported ??= []).push([fileIndex, index]);
      t.inflight.delete(key);
      this.emit({ type: "transferUpdated", transfer: this.summary(id) });
      await this.#finishReadyFiles(t);
      this.#pumpPeer(t.peer);
    }).catch((error) => {
      t.inflight.delete(key);
      this.#failTransfer(id, error?.message || "Failed saving received chunk");
    });
  }

  async #finishEmptyFiles(t) {
    for (const fi of t.accepted) {
      const rf = t.recvFiles?.[fi];
      if (!rf || t.finished[fi]) continue;
      if (rf.count === 0) {
        const entry = t.manifest.files[fi];
        await t.sink.open(fi, entry);
        rf.opened = true;
      }
    }
    await this.#finishReadyFiles(t);
  }

  async #finishReadyFiles(t) {
    if (t.role !== "Receiver" || t.status !== "Active") return;
    let changed = false;
    for (const fi of t.accepted) {
      if (t.finished[fi] || t.failed?.has(fi)) continue;
      const rf = t.recvFiles?.[fi];
      if (!rf || !rf.hashes || rf.doneCount !== rf.count || rf.finalizing) continue;
      rf.finalizing = true;
      try {
        const result = await t.sink.finishFile(fi, t.manifest.files[fi]);
        t.finished[fi] = true;
        changed = true;
        this.emit({ type: "fileCompleted", id: t.id, fileIndex: fi, result });
      } finally {
        rf.finalizing = false;
      }
    }
    if (changed) {
      this.#settle(t);
      this.emit({ type: "transferUpdated", transfer: this.summary(t.id) });
    }
  }

  /** Give up on one file; the rest of the transfer carries on. */
  #failFile(t, fi, reason) {
    if (this.#isTerminal(t) || !t.accepted.includes(fi) || t.finished[fi]) return;
    t.failed ??= new Map();
    if (t.failed.has(fi)) return;
    t.failed.set(fi, reason);
    for (const key of [...t.inflight.keys()]) {
      if (key.startsWith(`${fi}:`)) t.inflight.delete(key);
    }
    t.hashInflight.delete(fi);
    const rf = t.recvFiles?.[fi];
    if (t.role === "Receiver" && rf?.opened && t.sink?.abortFile) {
      rf.opened = false;
      (rf.writeChain ?? Promise.resolve()).catch(() => {})
        .then(() => t.sink.abortFile(fi, t.manifest.files[fi])).catch(() => {});
    }
    this.emit({ type: "warning", id: t.id, peer: t.peer, message: reason });
    this.#settle(t);
    this.emit({ type: "transferUpdated", transfer: this.summary(t.id) });
  }

  /**
   * Once every accepted file is finished or given up on, end the transfer:
   * Completed if anything arrived, Failed if nothing could. A sender only
   * learns that files arrived from the receiver's Done.
   */
  #settle(t) {
    if (t.status !== "Active" || !t.accepted.length) return;
    const live = t.accepted.filter((fi) => !t.failed?.has(fi));
    const open = t.role === "Receiver" ? live.some((fi) => !t.finished[fi]) : live.length > 0;
    if (open) return;
    t.inflight.clear();
    t.hashInflight.clear();
    if (!live.length) {
      t.status = "Failed";
      t.reason = t.failed.size === 1 ? [...t.failed.values()][0] : "none of the files could be sent";
      return;
    }
    t.status = "Completed";
    const sent = this.#sendAll(t.peer, { type: "Done", id: t.idBytes }, true);
    t.notifyPending = !sent;
  }

  #onFileFailed(sess, idBytes, fi, reason) {
    const t = this.transfers.get(hex(idBytes));
    if (!t || t.peer !== sess.peer || t.role !== "Receiver") return;
    this.#failFile(t, fi, reason);
    this.#pumpPeer(t.peer);
  }

  #onControl(sess, idBytes, control) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer || this.#isTerminal(t)) return;
    // Peers repeat their pause state periodically: only a change counts.
    if ((control.type === "Pause" && t.pausedRemote) || (control.type === "Resume" && !t.pausedRemote)) return;
    if (control.type === "Pause") {
      t.pausedRemote = true;
    } else if (control.type === "Resume") {
      t.pausedRemote = false;
    } else if (control.type === "Cancel") {
      t.status = "Cancelled";
      t.byLocal = false;
      t.reason = control.reason;
      this.#cleanupReceiver(t);
    }
    t.inflight.clear();
    t.hashInflight.clear();
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
    this.#pumpPeer(sess.peer);
  }

  #onResume(sess, idBytes, role, digest, paused) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer) {
      sess.enqueue({
        type: "Control",
        id: idBytes,
        control: { type: "Cancel", reason: "unknown transfer" },
      }, true);
      return;
    }
    if (!equal(t.digest, digest) || t.role === role.type) {
      sess.enqueue({
        type: "Error",
        id: idBytes,
        code: { type: "NotAuthorized" },
        message: "manifest mismatch",
      }, true);
      return;
    }
    if (t.status === "Completed" && t.role === "Receiver") {
      sess.enqueue({ type: "Done", id: idBytes }, true);
      return;
    }
    if (["Cancelled", "Rejected", "Failed"].includes(t.status)) {
      sess.enqueue({
        type: "Control",
        id: idBytes,
        control: { type: "Cancel", reason: t.reason ?? "transfer no longer active" },
      }, true);
      return;
    }
    if (t.pausedRemote !== paused) t.pausedRemote = paused;
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
    this.#pumpPeer(sess.peer);
  }

  #onDone(sess, idBytes) {
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer) return;
    if (t.role === "Sender" && (t.status === "Active" || t.status === "Offered")) {
      t.status = "Completed";
      this.emit({ type: "transferUpdated", transfer: this.summary(id) });
    }
  }

  #onError(sess, idBytes, code, message) {
    if (!idBytes) return;
    const id = hex(idBytes);
    const t = this.transfers.get(id);
    if (!t || t.peer !== sess.peer) return;
    if (code.type === "SourceChanged") {
      this.#failTransfer(id, `Sender reports: ${message}`);
    } else {
      this.emit({ type: "warning", id, peer: sess.peer, message: `${code.type}: ${message}` });
    }
  }

  #failTransfer(id, reason) {
    const t = this.transfers.get(id);
    if (!t || this.#isTerminal(t)) return;
    t.status = "Failed";
    t.reason = reason;
    this.#cleanupReceiver(t);
    this.emit({ type: "warning", id, peer: t.peer, message: reason });
    this.emit({ type: "transferUpdated", transfer: this.summary(id) });
  }

  #pumpPeer(peerKey) {
    const sessions = this.sessions.get(peerKey);
    if (!sessions?.length) return;
    const now = Date.now();
    for (const t of this.transfers.values()) {
      if (t.peer !== peerKey || t.role !== "Receiver" || t.status !== "Active" || t.pausedLocal || t.pausedRemote) {
        continue;
      }
      const wanted = [];
      const budget = Math.max(0, this.maxInflight - t.inflight.size);
      for (const fi of t.accepted) {
        const rf = t.recvFiles?.[fi];
        if (!rf || t.finished[fi] || t.failed?.has(fi)) continue;
        if (!rf.hashes) {
          if (!t.hashInflight.has(fi)) {
            const sess = sessions[0];
            t.hashInflight.set(fi, { at: now, sid: sess.id });
            if (rf.isCdc) {
              sess.enqueue({
                type: "GetChunkMap",
                id: t.idBytes,
                file: fi,
                start: BigInt(rf.partialChunks.length),
                count: MAX_HASHES,
              }, true);
            } else {
              const start = rf.partialHashes.length;
              const count = Math.min(rf.count - start, MAX_HASHES);
              sess.enqueue({
                type: "GetHashes",
                id: t.idBytes,
                file: fi,
                start: BigInt(start),
                count,
              }, true);
            }
          }
          continue;
        }
        for (let idx = 0; idx < rf.count && wanted.length < budget; idx++) {
          if (!rf.done[idx] && !t.inflight.has(`${fi}:${idx}`)) {
            wanted.push([fi, idx]);
          }
        }
        if (wanted.length >= budget) break;
      }
      for (let i = 0; i < wanted.length; i += 8) {
        const batch = wanted.slice(i, i + 8);
        const sess = sessions[(i / 8) % sessions.length];
        const byFile = new Map();
        for (const [fi, idx] of batch) {
          t.inflight.set(`${fi}:${idx}`, { at: now, sid: sess.id });
          let ranges = byFile.get(fi);
          if (!ranges) {
            ranges = [];
            byFile.set(fi, ranges);
          }
          const last = ranges[ranges.length - 1];
          if (last && Number(last.start) + last.count === idx) {
            last.count += 1;
          } else {
            ranges.push({ start: BigInt(idx), count: 1 });
          }
        }
        for (const [fi, ranges] of byFile.entries()) {
          sess.enqueue({ type: "Request", id: t.idBytes, file: fi, ranges }, true);
        }
      }
    }
  }

  #tick() {
    if (this.closed) return;
    const now = Date.now();
    const pumpPeers = new Set();
    const dialPeers = new Set();
    for (const t of this.transfers.values()) {
      let expired = false;
      for (const [k, v] of t.inflight.entries()) {
        if (now - v.at >= this.requestTimeoutMs) {
          t.inflight.delete(k);
          expired = true;
        }
      }
      for (const [k, v] of t.hashInflight.entries()) {
        if (now - v.at >= this.requestTimeoutMs) {
          t.hashInflight.delete(k);
          expired = true;
        }
      }
      // Timed-out requests, or an active download with nothing in flight
      // (a lost reply): ask again.
      const idle = t.role === "Receiver" && t.status === "Active" && !t.pausedLocal && !t.pausedRemote
        && t.inflight.size === 0 && t.hashInflight.size === 0;
      if (expired || idle) pumpPeers.add(t.peer);
      if ((t.status === "Offered" || t.status === "Active" || t.notifyPending) && !t.pausedLocal) {
        dialPeers.add(t.peer);
      }
    }
    for (const peerKey of pumpPeers) this.#pumpPeer(peerKey);
    // Tell senders which chunks arrived, if they understand it.
    for (const t of this.transfers.values()) {
      if (!t.unreported?.length) continue;
      const sess = (this.sessions.get(t.peer) ?? []).find((s) => s.features?.has("have"));
      if (!sess) {
        if ((this.sessions.get(t.peer)?.length ?? 0) > 0) t.unreported = [];
        continue;
      }
      const batch = t.unreported.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
      t.unreported = [];
      let cur = null;
      for (const [file, index] of batch) {
        if (!cur || cur.file !== file || cur.ranges.length >= 1024) {
          if (cur) sess.enqueue(cur, true);
          cur = { type: "Have", id: t.idBytes, file, ranges: [] };
        }
        const last = cur.ranges[cur.ranges.length - 1];
        if (last && Number(last.start) + last.count === index) last.count += 1;
        else cur.ranges.push({ start: BigInt(index), count: 1 });
      }
      if (cur) sess.enqueue(cur, true);
    }
    if (!this.rendezvous) return;
    for (const peerKey of dialPeers) {
      if ((this.sessions.get(peerKey)?.length ?? 0) > 0) continue;
      const state = this.dialing.get(peerKey) ?? { active: false, nextAt: 0, delayMs: 500 };
      if (state.active || now < state.nextAt) continue;
      state.active = true;
      this.dialing.set(peerKey, state);
      this.connectPeer(peerKey).then(() => {
        this.dialing.delete(peerKey);
      }).catch(() => {
        state.active = false;
        state.nextAt = Date.now() + state.delayMs;
        state.delayMs = Math.min(30_000, state.delayMs * 2);
      });
    }
  }

  close() {
    this.closed = true;
    clearInterval(this.tickTimer);
    for (const list of this.sessions.values()) {
      for (const sess of list) sess.close(new Error("Client shutdown"));
    }
    this.sessions.clear();
    this.rendezvous?.close();
  }
}
