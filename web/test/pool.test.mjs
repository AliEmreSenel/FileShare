import assert from "node:assert/strict";
import test from "node:test";

import { ByteStream, random } from "../../crates/fileshare-server/static/v2/bytes.js";
import { identityFromSeed, newIdentity, openIdentity, sealIdentity } from "../../crates/fileshare-server/static/v2/identity.js";
import { RendezvousPool } from "../../crates/fileshare-server/static/v2/pool.js";
import { FileshareClient, createMemorySink } from "../../crates/fileshare-server/static/v2/client.js";

/** A stand-in for one rendezvous server. */
function fakeServer(url, { up = true, records = [], dialOk = true } = {}) {
  const host = new URL(url).host;
  return {
    url,
    up,
    online: false,
    limits: { relay_bytes_per_sec: 1 },
    turn: [],
    claims: [],
    dials: 0,
    get addresses() {
      return [`relay+ws://${host}/me`];
    },
    async connect() {
      if (!this.up) throw new Error(`${host} down`);
      this.online = true;
    },
    async publish() {},
    async claim() {
      this.claims.push(host);
      return `np-${host}`;
    },
    release() {},
    async lookup() {
      return records;
    },
    async lookupNameplate() {
      return records;
    },
    routes(peer, addresses) {
      return { rtc: false, relay: addresses.includes(`relay+ws://${host}/${peer}`) };
    },
    async dial() {
      this.dials += 1;
      if (!dialOk) throw new Error(`${host} relay failed`);
      return `stream-via-${host}`;
    },
    close() {
      this.online = false;
    },
  };
}

function pool(servers) {
  const byUrl = new Map(servers.map((s) => [s.url, s]));
  return new RendezvousPool(servers.map((s) => s.url), {}, {}, (url) => byUrl.get(url));
}

test("RendezvousPool connects while a server is down and claims codes on the first reachable one", async () => {
  const a = fakeServer("ws://a.example/v2/ws", { up: false });
  const b = fakeServer("ws://b.example/v2/ws");
  const p = pool([a, b]);
  try {
    await p.connect();
    assert.ok(p.online);
    assert.deepEqual(p.addresses, ["relay+ws://b.example/me"]);
    assert.equal(await p.claim(), "np-b.example");
    assert.deepEqual(p.servers.map((s) => s.online), [false, true]);
  } finally {
    p.close();
  }
});

test("RendezvousPool merges lookups and fails over when a relay dial breaks", async () => {
  const rec = { peer: new Uint8Array([1, 2]), addresses: ["relay+ws://a.example/peer", "relay+ws://b.example/peer"] };
  const a = fakeServer("ws://a.example/v2/ws", { records: [rec], dialOk: false });
  const b = fakeServer("ws://b.example/v2/ws", { records: [rec] });
  const p = pool([a, b]);
  try {
    await p.connect();
    await Promise.all([a.connect(), b.connect()]);
    const found = await p.lookup("peer");
    assert.equal(found.length, 1, "the same record from two servers is listed once");
    const routes = p.routes("peer", rec.addresses);
    assert.ok(routes.relay);
    assert.equal(await p.dial("peer", routes), "stream-via-b.example");
    assert.equal(a.dials, 1);
    // The failed server now ranks below the working one.
    assert.equal(p.routes("peer", rec.addresses).via[0].m.url, "ws://b.example/v2/ws");
  } finally {
    p.close();
  }
});

test("RendezvousPool reports no server when all are down", async () => {
  const p = pool([fakeServer("ws://a.example/v2/ws", { up: false })]);
  try {
    await assert.rejects(p.connect(), /No rendezvous server is reachable/);
  } finally {
    p.close();
  }
});

test("a seed-based identity is stored sealed and opens to the same key", async () => {
  const seed = random(32);
  const id = identityFromSeed(seed);
  const stored = await sealIdentity(id);
  assert.equal(stored.seed, undefined, "the raw seed is not stored");
  assert.ok(stored.sealed.length > 32);
  assert.equal(stored.wrapKey.extractable, false);
  const opened = await openIdentity(stored);
  assert.deepEqual(opened.seed, seed);
  assert.deepEqual(opened.publicKey, id.publicKey);
  const tampered = { ...stored, sealed: stored.sealed.slice() };
  tampered.sealed[0] ^= 1;
  await assert.rejects(openIdentity(tampered));
});

function streamPair() {
  let a;
  let b;
  a = new ByteStream(async (bytes) => b.push(bytes.slice()), () => b.close(), "LoopA");
  b = new ByteStream(async (bytes) => a.push(bytes.slice()), () => a.close(), "LoopB");
  return { a, b };
}

function waitFor(client, predicate, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      off();
      reject(new Error("Timed out waiting for client event"));
    }, timeoutMs);
    const off = client.on((event) => {
      if (predicate(event)) {
        clearTimeout(timer);
        off();
        resolve(event);
      }
    });
  });
}

test("FileshareClient retries a failed transfer once the file is readable again", async () => {
  const alice = new FileshareClient(await newIdentity(), { chunkSize: 4096, tickMs: 100 });
  const bob = new FileshareClient(await newIdentity(), { chunkSize: 4096, tickMs: 100 });
  try {
    const { a, b } = streamPair();
    await Promise.all([
      alice.connectDirect(a, { initiator: true }),
      bob.connectDirect(b, { initiator: false }),
    ]);
    const data = random(4096 * 2 + 9);
    const file = {
      size: data.length,
      dead: false,
      slice: (s, e) => (file.dead ? { arrayBuffer: async () => { throw new Error("NotReadableError"); } } : data.slice(s, e)),
    };
    const offer = waitFor(bob, (e) => e.type === "offerReceived");
    const id = await alice.sendFiles(bob.peer, [{ path: "doc.bin", file }], { chunkSize: 4096 });
    await offer;
    file.dead = true;
    const received = new Map();
    const bobFailed = waitFor(bob, (e) => e.type === "transferUpdated" && e.transfer?.id === id && e.transfer.status === "Failed");
    const aliceFailed = waitFor(alice, (e) => e.type === "transferUpdated" && e.transfer?.id === id && e.transfer.status === "Failed");
    await bob.acceptTransfer(id, { sink: createMemorySink((_i, entry, blob) => received.set(entry.path, blob)) });
    await Promise.all([bobFailed, aliceFailed]);
    assert.throws(() => alice.retryTransfer("nope"), /failed transfers/);

    file.dead = false;
    const bobDone = waitFor(bob, (e) => e.type === "transferUpdated" && e.transfer?.id === id && e.transfer.status === "Completed");
    alice.retryTransfer(id);
    bob.retryTransfer(id);
    await bobDone;
    assert.deepEqual(new Uint8Array(await received.get("doc.bin").arrayBuffer()), data);
  } finally {
    alice.close();
    bob.close();
  }
});
