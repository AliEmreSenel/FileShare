import assert from "node:assert/strict";
import test from "node:test";

import { ByteStream, concat, random, utf8 } from "../../crates/fileshare-server/static/v2/bytes.js";
import { newIdentity } from "../../crates/fileshare-server/static/v2/identity.js";
import { authenticate, parseCode } from "../../crates/fileshare-server/static/v2/noise.js";
import { cdcFileRoot, chunkHash, signManifest } from "../../crates/fileshare-server/static/v2/wire.js";
import { FileshareClient, createMemorySink } from "../../crates/fileshare-server/static/v2/client.js";

function streamPair({ corruptChunkOnce = false } = {}) {
  let a;
  let b;
  let corrupted = false;
  a = new ByteStream(async (bytes) => {
    const copy = bytes.slice();
    if (corruptChunkOnce && !corrupted && copy.length > 4000) {
      corrupted = true;
      copy[copy.length - 10] ^= 0xff;
    }
    b.push(copy);
  }, () => b.close(), "LoopA");
  b = new ByteStream(async (bytes) => {
    a.push(bytes.slice());
  }, () => a.close(), "LoopB");
  return { a, b };
}

function makeFakeCodeClient(alice, bob, secret = "violet-otter-tango") {
  const np = "482913";
  const slot = { nameplate: np, secret, code: `${np}-${secret}`, failures: 0, expiresAt: Date.now() + 60_000 };
  bob.codes.set(np, slot);
  return slot;
}

function waitForEvent(client, predicate, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      off();
      reject(new Error("Timed out waiting for client event"));
    }, timeoutMs);
    const off = client.on((event) => {
      try {
        if (predicate(event)) {
          clearTimeout(timer);
          off();
          resolve(event);
        }
      } catch (err) {
        clearTimeout(timer);
        off();
        reject(err);
      }
    });
  });
}

test("FileshareClient transfers multi-chunk files, empty file, and nested folder over PAKE", async () => {
  const idA = await newIdentity();
  const idB = await newIdentity();
  const alice = new FileshareClient(idA, { chunkSize: 4096, tickMs: 100 });
  const bob = new FileshareClient(idB, { chunkSize: 4096, tickMs: 100 });
  try {
    const slot = makeFakeCodeClient(alice, bob);
    const { a, b } = streamPair();

    const [peerB, peerA] = await Promise.all([
      alice.connectDirect(a, { initiator: true, code: parseCode(slot.code) }),
      bob.acceptLink(b, alice.peer).then(() => alice.peer),
    ]);
    assert.equal(peerB, bob.peer);
    assert.equal(peerA, alice.peer);

    const payloadA = random(4096 * 4 + 321);
    const payloadB = utf8("nested file content");
    const empty = new Uint8Array(0);

    const offerPromise = waitForEvent(bob, (e) => e.type === "offerReceived");
    const txId = await alice.sendFiles(bob.peer, [
      { path: "bundle/big.bin", file: payloadA },
      { path: "bundle/sub/note.txt", file: payloadB },
      { path: "empty.txt", file: empty },
    ], { chunkSize: 4096, message: "folder transfer" });

    const { transfer: offer } = await offerPromise;
    assert.equal(offer.id, txId);
    assert.equal(offer.message, "folder transfer");
    assert.equal(offer.files.length, 3);
    assert.equal(offer.bytesTotal, payloadA.length + payloadB.length);

    const received = new Map();
    const bobDone = waitForEvent(bob, (e) => e.type === "transferUpdated" && e.transfer.id === txId && e.transfer.status === "Completed");
    const aliceDone = waitForEvent(alice, (e) => e.type === "transferUpdated" && e.transfer.id === txId && e.transfer.status === "Completed");

    await bob.acceptTransfer(txId, {
      sink: createMemorySink((_idx, entry, blob) => {
        received.set(entry.path, blob);
      }),
    });

    await Promise.all([bobDone, aliceDone]);
    assert.equal(received.size, 3);
    assert.deepEqual(new Uint8Array(await received.get("bundle/big.bin").arrayBuffer()), payloadA);
    assert.deepEqual(new Uint8Array(await received.get("bundle/sub/note.txt").arrayBuffer()), payloadB);
    assert.equal((await received.get("empty.txt").arrayBuffer()).byteLength, 0);
  } finally {
    alice.close();
    bob.close();
  }
});

test("FileshareClient pauses, resumes, and cancels with sink abort cleanup", async () => {
  const idA = await newIdentity();
  const idB = await newIdentity();
  const alice = new FileshareClient(idA, { chunkSize: 4096, tickMs: 100 });
  const bob = new FileshareClient(idB, { chunkSize: 4096, tickMs: 100 });
  try {
    const { a, b } = streamPair();
    await Promise.all([
      alice.connectDirect(a, { initiator: true }),
      bob.connectDirect(b, { initiator: false }),
    ]);

    // Pause / Resume test on a multi-chunk file
    const data = random(4096 * 6 + 100);
    const offerWait = waitForEvent(bob, (e) => e.type === "offerReceived");
    const id1 = await alice.sendFiles(bob.peer, [{ path: "paused.bin", file: data }], { chunkSize: 4096 });
    await offerWait;

    const doneWait = waitForEvent(bob, (e) => e.type === "transferUpdated" && e.transfer.id === id1 && e.transfer.status === "Completed");
    const out = new Map();
    await bob.acceptTransfer(id1, {
      sink: createMemorySink((_i, entry, blob) => { out.set(entry.path, blob); }),
    });
    bob.pauseTransfer(id1);
    assert.equal(bob.summary(id1).pausedLocal, true);
    bob.resumeTransfer(id1);
    assert.equal(bob.summary(id1).pausedLocal, false);
    await doneWait;
    assert.deepEqual(new Uint8Array(await out.get("paused.bin").arrayBuffer()), data);

    // Cancel + sink abortFile cleanup test after at least one chunk is written
    const aborted = [];
    const offer2 = waitForEvent(bob, (e) => e.type === "offerReceived");
    const id2 = await alice.sendFiles(bob.peer, [{ path: "cancel.bin", file: random(4096 * 4) }], { chunkSize: 4096 });
    await offer2;
    const aliceCancelled = waitForEvent(alice, (e) => e.type === "transferUpdated" && e.transfer.id === id2 && e.transfer.status === "Cancelled");
    let firstWrite;
    const wroteOne = new Promise((resolve) => { firstWrite = resolve; });
    await bob.acceptTransfer(id2, {
      sink: {
        async open() {},
        async writeChunk() { firstWrite(); },
        async finishFile() {},
        async abortFile(i, entry) { aborted.push(entry.path); },
      },
    });
    await wroteOne;
    await bob.cancelTransfer(id2, "stopped by test");
    await aliceCancelled;
    assert.deepEqual(aborted, ["cancel.bin"]);
    assert.equal(bob.summary(id2).status, "Cancelled");
  } finally {
    alice.close();
    bob.close();
  }
});

test("FileshareClient burns pairing code after 3 wrong guesses and detects mutated source", async () => {
  const idA = await newIdentity();
  const idB = await newIdentity();
  const alice = new FileshareClient(idA, { chunkSize: 4096, tickMs: 100 });
  const bob = new FileshareClient(idB, { chunkSize: 4096, tickMs: 100 });
  try {
    makeFakeCodeClient(alice, bob, "violet-otter-tango");
    for (let attempt = 0; attempt < 3; attempt++) {
      const { a, b } = streamPair();
      const serverDone = bob.acceptLink(b, alice.peer);
      await assert.rejects(() => alice.connectDirect(a, {
        initiator: true,
        code: parseCode("482913-wrong-wrong-wrong"),
      }));
      await serverDone;
    }
    assert.equal(bob.codes.has("482913"), false);

    // Source mutation detection
    const { a, b } = streamPair();
    await Promise.all([
      alice.connectDirect(a, { initiator: true }),
      bob.connectDirect(b, { initiator: false }),
    ]);
    const mutable = random(4096 * 2);
    const offerWait = waitForEvent(bob, (e) => e.type === "offerReceived");
    const id = await alice.sendFiles(bob.peer, [{ path: "mutated.bin", file: mutable }], { chunkSize: 4096 });
    await offerWait;
    // Mutate sender buffer after manifest was signed
    mutable[123] ^= 0xff;
    const aliceFailed = waitForEvent(alice, (e) => e.type === "transferUpdated" && e.transfer.id === id && e.transfer.status === "Failed");
    const bobFailed = waitForEvent(bob, (e) => e.type === "transferUpdated" && e.transfer.id === id && e.transfer.status === "Failed");
    await bob.acceptTransfer(id, { sink: createMemorySink() });
    await Promise.all([aliceFailed, bobFailed]);
  } finally {
    alice.close();
    bob.close();
  }
});

test("FileshareClient fails only the file that broke and delivers the rest", async () => {
  const alice = new FileshareClient(await newIdentity(), { chunkSize: 4096, tickMs: 100 });
  const bob = new FileshareClient(await newIdentity(), { chunkSize: 4096, tickMs: 100 });
  try {
    const { a, b } = streamPair();
    await Promise.all([
      alice.connectDirect(a, { initiator: true }),
      bob.connectDirect(b, { initiator: false }),
    ]);
    const good = random(4096 * 3 + 7);
    const changed = random(4096 * 2);
    const vanished = random(4096);
    // A picked file that the browser can no longer read (deleted on disk).
    const gone = { size: vanished.length, slice: (s, e) => (gone.dead ? { arrayBuffer: async () => { throw new Error("NotReadableError"); } } : vanished.slice(s, e)) };
    const offerWait = waitForEvent(bob, (e) => e.type === "offerReceived");
    const id = await alice.sendFiles(bob.peer, [
      { path: "good.bin", file: good },
      { path: "changed.bin", file: changed },
      { path: "gone.bin", file: gone },
    ], { chunkSize: 4096 });
    await offerWait;
    changed[5] ^= 0xff;
    gone.dead = true;
    const received = new Map();
    const bobDone = waitForEvent(bob, (e) => e.type === "transferUpdated" && e.transfer.id === id && e.transfer.status === "Completed");
    const aliceDone = waitForEvent(alice, (e) => e.type === "transferUpdated" && e.transfer.id === id && e.transfer.status === "Completed");
    await bob.acceptTransfer(id, {
      sink: createMemorySink((_idx, entry, blob) => received.set(entry.path, blob)),
    });
    const { transfer } = await bobDone;
    await aliceDone;
    assert.deepEqual([...received.keys()], ["good.bin"]);
    assert.deepEqual(new Uint8Array(await received.get("good.bin").arrayBuffer()), good);
    const byPath = Object.fromEntries(transfer.files.map((f) => [f.path, f]));
    assert.match(byPath["changed.bin"].failed, /changed/);
    assert.match(byPath["gone.bin"].failed, /can't be read/);
    assert.equal(byPath["good.bin"].failed, null);
    assert.equal(transfer.bytesDone, transfer.bytesTotal);
    assert.equal(transfer.bytesTotal, good.length);
    for (const side of [alice, bob]) {
      const map = side.transferMap(id);
      assert.equal(map.chunks, 7);
      assert.equal(map.files.length, 3);
      assert.equal(map.total_bytes, good.length + changed.length + vanished.length);
      assert.ok(map.flags.some((f) => f & 8), "failed files are marked");
      // Everything that isn't part of a failed file is verified.
      map.done.forEach((d, c) => assert.ok(map.flags[c] & 8 || d === 255, `cell ${c}`));
    }
  } finally {
    alice.close();
    bob.close();
  }
});

test("FileshareClient resumes a download after the page crashed", async () => {
  const idB = await newIdentity();
  const alice = new FileshareClient(await newIdentity(), { chunkSize: 4096, tickMs: 100 });
  let bob = new FileshareClient(idB, { chunkSize: 4096, tickMs: 100 });
  // Survives the "crash", like the origin private file system does.
  const disk = new Map();
  const diskSink = (onFinish, { stallAt = Infinity } = {}) => ({
    async open() {},
    writeChunk(fi, ci, _off, data) {
      if (ci >= stallAt) return new Promise(() => {}); // the tab dies here
      disk.set(`${fi}:${ci}`, data.slice());
      return Promise.resolve();
    },
    async finishFile(fi, entry) {
      const n = Math.ceil(Number(entry.size) / 4096);
      const parts = Array.from({ length: n }, (_, i) => disk.get(`${fi}:${i}`));
      onFinish(entry.path, Buffer.concat(parts));
      return { path: entry.path };
    },
    async abortFile() {},
  });
  try {
    let { a, b } = streamPair();
    await Promise.all([alice.connectDirect(a, { initiator: true }), bob.connectDirect(b, { initiator: false })]);
    const data = random(4096 * 6 + 100);
    const offerWait = waitForEvent(bob, (e) => e.type === "offerReceived");
    const id = await alice.sendFiles(bob.peer, [{ path: "big.bin", file: data }], { chunkSize: 4096 });
    const { transfer } = await offerWait;
    const saved = { peer: transfer.peer, signed: bob.transfers.get(id).signed, accepted: [0] };
    await bob.acceptTransfer(id, { sink: diskSink(() => {}, { stallAt: 3 }) });
    // Wait until the first chunks are stored, then the tab is gone.
    for (let i = 0; i < 100 && disk.size < 3; i++) await new Promise((r) => setTimeout(r, 20));
    assert.equal(disk.size, 3);
    bob.close();

    bob = new FileshareClient(idB, { chunkSize: 4096, tickMs: 100 });
    let got = null;
    const done = { 0: Array.from({ length: 7 }, (_, i) => disk.has(`0:${i}`)) };
    await bob.restoreReceiver({ ...saved, done }, diskSink((_p, bytes) => (got = bytes)));
    const finished = waitForEvent(bob, (e) => e.type === "transferUpdated" && e.transfer.id === id && e.transfer.status === "Completed");
    ({ a, b } = streamPair());
    await Promise.all([alice.connectDirect(a, { initiator: true }), bob.connectDirect(b, { initiator: false })]);
    await finished;
    assert.deepEqual(new Uint8Array(got), data);
  } finally {
    alice.close();
    bob.close();
  }
});

test("FileshareClient receives v3 CDC manifest via GetChunkMap/ChunkMap with variable chunk sizes", async () => {
  const idA = await newIdentity();
  const idB = await newIdentity();
  const alice = new FileshareClient(idA, { tickMs: 100 });
  const bob = new FileshareClient(idB, { tickMs: 100 });
  try {
    const { a, b } = streamPair();
    const data = random(23_000);
    const slices = [data.subarray(0, 7000), data.subarray(7000, 18_000), data.subarray(18_000, 23_000)];
    const pairs = slices.map((s) => [s.length, chunkHash(s)]);
    const root = cdcFileRoot(pairs);
    const tid = random(16);
    const manifest = {
      version: 3,
      id: tid,
      sender: idA.publicKey,
      recipient: idB.publicKey,
      createdAt: BigInt(Math.floor(Date.now() / 1000)),
      chunkSize: 256 * 1024,
      files: [{ path: "cdc.bin", size: BigInt(data.length), root, mode: null, mtime: null, mime: null }],
      message: "v3 cdc test",
    };
    const signed = await signManifest(manifest, idA);

    const [sessA] = await Promise.all([
      authenticate(a, idA, { initiator: true, expect: idB.publicKey }),
      bob.connectDirect(b, { initiator: false }),
    ]);

    const { encodeMessage, decodeMessage } = await import("../../crates/fileshare-server/static/v2/wire.js");
    const bobOffer = waitForEvent(bob, (e) => e.type === "offerReceived");
    const bobDone = waitForEvent(bob, (e) => e.type === "transferUpdated" && e.transfer.status === "Completed");

    const senderLoop = (async () => {
      await sessA.send(encodeMessage({ type: "Hello", version: 2, agent: "mock-cdc-sender", features: ["cdc", "have"] }));
      await sessA.send(encodeMessage({ type: "Offer", manifest: signed }));
      while (true) {
        const raw = await sessA.recv();
        const m = decodeMessage(raw);
        if (m.type === "GetChunkMap") {
          await sessA.send(encodeMessage({ type: "ChunkMap", id: tid, file: m.file, start: 0n, chunks: pairs }));
        } else if (m.type === "Request") {
          for (const r of m.ranges) {
            for (let k = 0; k < r.count; k++) {
              const idx = Number(r.start) + k;
              await sessA.send(encodeMessage({ type: "Chunk", id: tid, file: m.file, index: BigInt(idx), data: slices[idx] }));
            }
          }
        } else if (m.type === "Done") {
          break;
        }
      }
    })().catch(() => {});

    const { transfer } = await bobOffer;
    const received = new Map();
    await bob.acceptTransfer(transfer.id, {
      sink: createMemorySink((_idx, entry, blob) => {
        received.set(entry.path, blob);
      }),
    });
    await bobDone;
    await senderLoop;
    assert.deepEqual(new Uint8Array(await received.get("cdc.bin").arrayBuffer()), data);
  } finally {
    alice.close();
    bob.close();
  }
});
