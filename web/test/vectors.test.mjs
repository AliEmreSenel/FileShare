import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { ByteStream, concat, hex, peerBytes, peerId, unhex, utf8, writeRecord } from "../../crates/fileshare-server/static/v2/bytes.js";
import { fingerprint, identityFromSeed, sas, sign, verify } from "../../crates/fileshare-server/static/v2/identity.js";
import { beginSpake, noiseXX } from "../../crates/fileshare-server/static/v2/noise.js";
import {
  checkedPath, chunkHash, decodeManifest, decodeMessage, encodeMessage, fileRoot, manifestDigest,
  signManifest, verifyManifest, verifyPeerRecord,
} from "../../crates/fileshare-server/static/v2/wire.js";

const golden = JSON.parse(readFileSync(new URL("../vectors/golden.json", import.meta.url), "utf8"));

function streamPair() {
  let a;
  let b;
  const sentA = [];
  const sentB = [];
  a = new ByteStream(async (bytes) => {
    sentA.push(bytes.slice());
    b.push(bytes);
  }, () => b.close(), "LoopA");
  b = new ByteStream(async (bytes) => {
    sentB.push(bytes.slice());
    a.push(bytes);
  }, () => a.close(), "LoopB");
  return { a, b, sentA, sentB };
}

function splitRecords(writes) {
  const raw = concat(...writes);
  const records = [];
  for (let at = 0; at < raw.length;) {
    const len = (raw[at] << 8) | raw[at + 1];
    at += 2;
    records.push(raw.subarray(at, at + len));
    at += len;
  }
  return records;
}

test("identity peerId, fingerprint, SAS, and rendezvous auth match Rust", async () => {
  const alice = identityFromSeed(unhex(golden.identity.seedA));
  const bob = identityFromSeed(unhex(golden.identity.seedB));

  assert.equal(hex(alice.publicKey), golden.identity.pubA);
  assert.equal(peerId(alice.publicKey), golden.identity.peerIdA);
  assert.deepEqual(peerBytes(golden.identity.peerIdA), alice.publicKey);
  assert.equal(fingerprint(alice.publicKey), golden.identity.fingerprintA);

  assert.equal(hex(bob.publicKey), golden.identity.pubB);
  assert.equal(peerId(bob.publicKey), golden.identity.peerIdB);
  assert.equal(sas(alice.publicKey, bob.publicKey), golden.identity.sasAB);
  assert.equal(sas(bob.publicKey, alice.publicKey), golden.identity.sasAB);

  const rvInput = concat(
    utf8("fileshare v2 rendezvous auth\0"),
    unhex(golden.rendezvousAuth.nonce),
    utf8(golden.rendezvousAuth.host),
  );
  const sig = await sign(alice, rvInput);
  assert.equal(hex(sig), golden.rendezvousAuth.sig);
  assert.equal(await verify(alice.publicKey, sig, rvInput), true);
  assert.equal(await verify(bob.publicKey, sig, rvInput), false);
});

test("PeerRecord postcard encoding and signature match Rust", async () => {
  const rec = await verifyPeerRecord(unhex(golden.peerRecord.signedWire), 1_700_000_000_000);
  assert.equal(hex(rec.peer), golden.identity.pubA);
  assert.equal(rec.seq, BigInt(golden.peerRecord.seq));
  assert.equal(rec.expiresAt, BigInt(golden.peerRecord.expiresAt));
  assert.equal(rec.name, golden.peerRecord.name);
  assert.deepEqual(rec.addresses, golden.peerRecord.addresses);
});

test("Manifest bytes, chunk hashes, fileRoot, and Ed25519 signature match Rust", async () => {
  const alice = identityFromSeed(unhex(golden.identity.seedA));
  const bob = identityFromSeed(unhex(golden.identity.seedB));

  const data = unhex(golden.manifest.fileData);
  const h0 = chunkHash(data.subarray(0, 4096));
  const h1 = chunkHash(data.subarray(4096));
  assert.equal(hex(h0), golden.manifest.chunkHashes[0]);
  assert.equal(hex(h1), golden.manifest.chunkHashes[1]);

  const root = fileRoot(golden.manifest.chunkSize, data.length, [h0, h1]);
  const emptyRoot = fileRoot(golden.manifest.chunkSize, 0, []);
  assert.equal(hex(root), golden.manifest.fileRoot);
  assert.equal(hex(emptyRoot), golden.manifest.emptyRoot);

  const signed = {
    bytes: unhex(golden.manifest.signedBytes),
    sig: unhex(golden.manifest.signedSig),
  };
  assert.equal(hex(manifestDigest(signed)), golden.manifest.digest);

  const decoded = await verifyManifest(signed, alice.publicKey, bob.publicKey);
  assert.equal(hex(decoded.id), golden.manifest.transferIdHex);
  assert.equal(decoded.files[0].path, "folder/hello.bin");
  assert.equal(decoded.files[0].size, BigInt(data.length));
  assert.equal(hex(decoded.files[0].root), golden.manifest.fileRoot);
  assert.equal(decoded.files[1].path, "empty.txt");
  assert.equal(decoded.files[1].size, 0n);

  const reSigned = await signManifest(decoded, alice);
  assert.equal(hex(reSigned.bytes), golden.manifest.signedBytes);
  assert.equal(hex(reSigned.sig), golden.manifest.signedSig);
  assert.equal(hex(decodeManifest(reSigned.bytes).id), golden.manifest.transferIdHex);
});

test("all wire::Msg postcard encodings round-trip bit-exactly with Rust", () => {
  for (const [name, hexBytes] of Object.entries(golden.messages)) {
    const wireBytes = unhex(hexBytes);
    const decoded = decodeMessage(wireBytes);
    const reEncoded = encodeMessage(decoded);
    assert.equal(hex(reEncoded), hexBytes, `wire encoding mismatch for ${name}`);
  }
});

test("path validation rejects traversal and unsafe names", () => {
  for (const bad of ["", "/etc/passwd", "../x", "a/../b", "a//b", "./a", "a\\b", "C:x", "con", "a/NUL.txt", "a/b.", "a/ "]) {
    assert.throws(() => checkedPath(bad), { message: /file path/i }, `expected rejection for ${bad}`);
  }
  for (const ok of ["a", "a/b/c.txt", ".hidden", "a b/c"]) {
    assert.equal(checkedPath(ok), ok);
  }
});

async function verifyNoiseVector(vec, label) {
  const alice = identityFromSeed(unhex(golden.identity.seedA));
  const bob = identityFromSeed(unhex(golden.identity.seedB));
  const psk = vec.psk ? unhex(vec.psk) : undefined;
  const prologue = vec.prologue ? unhex(vec.prologue) : undefined;
  const { a, b, sentA, sentB } = streamPair();

  const [sessA, sessB] = await Promise.all([
    noiseXX(a, alice, {
      initiator: true,
      expect: bob.publicKey,
      psk,
      prologue,
      staticKey: unhex(vec.aliceStaticPriv),
      ephemeralKey: unhex(vec.aliceEphPriv),
    }),
    noiseXX(b, bob, {
      initiator: false,
      expect: alice.publicKey,
      psk,
      prologue,
      staticKey: unhex(vec.bobStaticPriv),
      ephemeralKey: unhex(vec.bobEphPriv),
    }),
  ]);

  assert.equal(hex(sessA.handshakeHash), vec.handshakeHash, `${label} initiator handshakeHash`);
  assert.equal(hex(sessB.handshakeHash), vec.handshakeHash, `${label} responder handshakeHash`);

  const recA = splitRecords(sentA);
  const recB = splitRecords(sentB);
  assert.equal(hex(recA[0]), vec.msg1, `${label} msg1`);
  assert.equal(hex(recB[0]), vec.msg2, `${label} msg2`);
  assert.equal(hex(recA[1]), vec.msg3, `${label} msg3`);
  assert.equal(hex(recB[1]), vec.confirm, `${label} key confirmation`);

  const smallPlain = unhex(vec.aliceSmallPlain);
  const bigPlain = unhex(vec.aliceBigPlain);
  const replyPlain = unhex(vec.bobReplyPlain);

  const beforeA = sentA.length;
  await sessA.send(smallPlain);
  assert.deepEqual(await sessB.recv(), smallPlain);
  const smallRecs = splitRecords(sentA.slice(beforeA));
  assert.deepEqual(smallRecs.map(hex), vec.aliceSmallRecords, `${label} small transport ciphertext`);

  const beforeBig = sentA.length;
  await sessA.send(bigPlain);
  assert.deepEqual(await sessB.recv(), bigPlain);
  const bigRecs = splitRecords(sentA.slice(beforeBig));
  assert.deepEqual(bigRecs.map(hex), vec.aliceBigRecords, `${label} fragmented transport ciphertext`);

  const beforeB = sentB.length;
  await sessB.send(replyPlain);
  assert.deepEqual(await sessA.recv(), replyPlain);
  const replyRecs = splitRecords(sentB.slice(beforeB));
  assert.deepEqual(replyRecs.map(hex), vec.bobReplyRecords, `${label} responder transport ciphertext`);

  sessA.close();
  sessB.close();
}

test("Noise_XX_25519_AESGCM_SHA256 transcript matches Rust snow bit-for-bit", async () => {
  await verifyNoiseVector(golden.noiseXx, "NoiseXX");
});

test("Noise_XXpsk3_25519_AESGCM_SHA256 transcript matches Rust snow bit-for-bit", async () => {
  await verifyNoiseVector(golden.noiseXxPsk3, "NoiseXXpsk3");
});

test("Noise_XXpsk3 with the bound preamble as prologue matches Rust snow bit-for-bit", async () => {
  await verifyNoiseVector(golden.noiseXxPsk3Bound, "NoiseXXpsk3Bound");
});

test("SPAKE2 symmetric Ed25519 matches Rust spake2 0.4 crate bit-for-bit", async () => {
  const vec = golden.spake2;
  const aliceSpake = await beginSpake(
    { nameplate: vec.nameplate, secret: vec.secret },
    unhex(vec.entropyA),
  );
  assert.equal(hex(aliceSpake.message), vec.msgA);
  const key = await aliceSpake.finish(unhex(vec.msgB));
  assert.equal(hex(key), vec.sharedKey);
});
