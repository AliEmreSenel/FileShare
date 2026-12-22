import {
  compare, concat, deadline, equal, random, readRecord, text, unhex, utf8, writeRecord,
} from "./bytes.js";
import { sign, verify } from "./identity.js";
import { ed25519, x25519 } from "./vendor.js";

export const SUITE = "noise-xx-25519-aesgcm-sha256";

/** The pairing code was tried and was wrong (it counts as a guess). */
export class WrongCodeError extends Error {
  constructor() {
    super("Wrong pairing code");
    this.wrongCode = true;
  }
}
const IDENTITY_CONTEXT = utf8("fileshare v2 noise identity\0");
const CONFIRM = utf8("fileshare v2 confirm");
const EMPTY = new Uint8Array();
const MAX_MESSAGE = 2 * 1024 * 1024;
const MAX_PAYLOAD = 65535 - 16 - 1;

const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

async function hkdf(salt, input, length, info = EMPTY) {
  const key = await crypto.subtle.importKey("raw", input, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8));
}

const EDWARDS_ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
const SPAKE_S = ed25519.Point.fromBytes(unhex("6f00dae87c1be1a73b5922ef431cd8f57879569c222d22b1cd71e8546ab8e6f1"));

function scalar(bytes, littleEndian) {
  let value = 0n;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8n) | BigInt(bytes[littleEndian ? bytes.length - 1 - i : i]);
  }
  return value % EDWARDS_ORDER;
}

export function parseCode(code) {
  const match = /^([a-z0-9_]{1,32})-([a-z]+-[a-z]+(?:-[a-z]+)?)$/i.exec(code.trim());
  if (!match || match[2].length > 128) throw new Error("Enter a pairing code such as 482913-violet-otter-tango");
  return { nameplate: match[1], secret: match[2].toLowerCase() };
}

// The symmetric Ed25519 SPAKE2 variant and transcript used by spake2 0.4.
export async function beginSpake(code, entropy = random(64)) {
  const password = utf8(code.secret);
  const identity = utf8(`fileshare v2 pake/${code.nameplate}`);
  const passwordScalar = scalar(await hkdf(EMPTY, password, 48, utf8("SPAKE2 pw")), false);
  const ephemeral = scalar(entropy, true);
  if (!ephemeral) throw new Error("Invalid SPAKE2 scalar");
  const mask = passwordScalar ? SPAKE_S.multiply(passwordScalar) : ed25519.Point.ZERO;
  const point = ed25519.Point.BASE.multiply(ephemeral).add(mask).toBytes();
  let finished = false;
  return {
    message: concat(Uint8Array.of(0x53), point),
    async finish(message) {
      if (finished || message.length !== 33 || message[0] !== 0x53) throw new Error("Invalid SPAKE2 message");
      finished = true;
      const remote = message.subarray(1);
      const unmasked = ed25519.Point.fromBytes(remote).subtract(mask);
      if (equal(point, remote) || unmasked.equals(ed25519.Point.ZERO) || !unmasked.isTorsionFree()) {
        throw new Error("Invalid SPAKE2 peer element");
      }
      const shared = unmasked.multiply(ephemeral).toBytes();
      const ordered = compare(point, remote) < 0 ? [point, remote] : [remote, point];
      return sha256(concat(await sha256(password), await sha256(identity), ...ordered, shared));
    },
  };
}

class Cipher {
  constructor(key, counter = 0n) {
    this.key = key;
    this.counter = counter;
  }

  static async from(bytes, counter) {
    const key = await crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
    return new Cipher(key, counter);
  }

  async apply(operation, bytes, aad = EMPTY) {
    if (this.counter >= (1n << 64n) - 1n) throw new Error("Noise nonce exhausted");
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setBigUint64(4, this.counter++);
    return new Uint8Array(await crypto.subtle[operation]({ name: "AES-GCM", iv, additionalData: aad }, this.key, bytes));
  }
}

class Symmetric {
  static async create(psk, prologue = EMPTY) {
    const name = utf8(`Noise_XX${psk ? "psk3" : ""}_25519_AESGCM_SHA256`);
    const hash = new Uint8Array(32);
    hash.set(name);
    const state = new Symmetric();
    state.chain = hash;
    state.hash = hash;
    state.psk = psk;
    await state.mixHash(prologue);
    return state;
  }

  async mixHash(bytes) {
    this.hash = await sha256(concat(this.hash, bytes));
  }

  async mixKey(bytes) {
    const keys = await hkdf(this.chain, bytes, 64);
    this.chain = keys.subarray(0, 32);
    this.cipher = await Cipher.from(keys.subarray(32));
  }

  async mixEphemeral(bytes) {
    await this.mixHash(bytes);
    if (this.psk) await this.mixKey(bytes);
  }

  async mixPsk() {
    if (!this.psk) return;
    const keys = await hkdf(this.chain, this.psk, 96);
    this.chain = keys.subarray(0, 32);
    await this.mixHash(keys.subarray(32, 64));
    this.cipher = await Cipher.from(keys.subarray(64));
  }

  async encrypt(bytes) {
    const encrypted = this.cipher ? await this.cipher.apply("encrypt", bytes, this.hash) : bytes;
    await this.mixHash(encrypted);
    return encrypted;
  }

  async decrypt(bytes) {
    const decrypted = this.cipher ? await this.cipher.apply("decrypt", bytes, this.hash) : bytes;
    await this.mixHash(bytes);
    return decrypted;
  }
}

const putString = (value) => {
  const bytes = utf8(value);
  return concat(Uint8Array.of(bytes.length), bytes);
};

async function getString(stream) {
  const [length] = await stream.read(1);
  return text(await stream.read(length));
}

// flags: 1 = PAKE-bound (a code), 2 = the preamble is bound into the
// handshake. Both sides then use `preamble ‖ reply` as the Noise
// prologue, so rewriting the offered suites breaks the handshake.
const FLAG_PAKE = 1;
const FLAG_BOUND = 2;

async function preamble(stream, initiator, code, claimCode) {
  if (initiator) {
    const sent = concat(utf8("FSV2"), Uint8Array.of(1), putString(SUITE),
      Uint8Array.of(FLAG_BOUND | (code ? FLAG_PAKE : 0)), putString(code?.nameplate ?? ""));
    await stream.write(sent);
    const chosen = await getString(stream);
    if (chosen !== SUITE) throw new Error("Peer does not support FileShare's browser cipher suite");
    return { code, prologue: concat(sent, putString(chosen)) };
  }
  if (text(await stream.read(4)) !== "FSV2") throw new Error("Invalid FileShare preamble");
  const [count] = await stream.read(1);
  if (count < 1 || count > 16) throw new Error("Invalid suite count");
  let supportsSuite = false;
  const offered = [];
  for (let i = 0; i < count; i++) {
    const suite = await getString(stream);
    offered.push(putString(suite));
    if (suite === SUITE) supportsSuite = true;
  }
  const [flags] = await stream.read(1);
  const nameplate = await getString(stream);
  if (nameplate.length > 32 || (flags & ~(FLAG_PAKE | FLAG_BOUND)) !== 0 || !!(flags & FLAG_PAKE) !== !!nameplate) {
    throw new Error("Invalid pairing preamble");
  }
  if (!supportsSuite) {
    await stream.write(Uint8Array.of(0));
    throw new Error("No mutually supported FileShare suite");
  }
  const selected = nameplate ? await claimCode?.(nameplate) : undefined;
  if (nameplate && selected?.nameplate !== nameplate) throw new Error("Pairing code has expired");
  const reply = putString(SUITE);
  await stream.write(reply);
  // Older initiators don't bind the preamble: no prologue then.
  const prologue = flags & FLAG_BOUND
    ? concat(utf8("FSV2"), Uint8Array.of(count), ...offered, Uint8Array.of(flags), putString(nameplate), reply)
    : EMPTY;
  return { code: selected, prologue };
}

async function identityPayload(identity, ownPublic, hash) {
  return concat(identity.publicKey, await sign(identity, concat(IDENTITY_CONTEXT, ownPublic, hash)));
}

async function checkIdentity(payload, remoteStatic, hash, expect) {
  const key = payload.subarray(0, 32);
  if (payload.length !== 96 || (expect && !equal(key, expect))
      || !await verify(key, payload.subarray(32), concat(IDENTITY_CONTEXT, remoteStatic, hash))) {
    throw new Error("Peer identity did not authenticate");
  }
  return key;
}

async function exactRecord(stream, length) {
  const record = await readRecord(stream, length);
  if (record.length !== length) throw new Error("Unexpected Noise record length");
  return record;
}

export async function authenticate(stream, identity, options) {
  try {
    return await deadline((async () => {
      const { code, prologue } = await preamble(stream, options.initiator, options.code, options.claimCode);
      let psk;
      if (code) {
        const spake = await beginSpake(code);
        if (options.initiator) await writeRecord(stream, spake.message);
        const remote = await exactRecord(stream, 33);
        if (!options.initiator) await writeRecord(stream, spake.message);
        psk = await spake.finish(remote);
      }
      const session = await noiseXX(stream, identity, { ...options, psk, prologue });
      return { ...session, nameplate: code?.nameplate };
    })(), 18_000, "FileShare handshake timed out");
  } catch (error) {
    stream.close(error);
    throw error;
  }
}

export async function noiseXX(stream, identity, {
  initiator, expect, psk, prologue = EMPTY, staticKey = random(32), ephemeralKey = random(32),
}) {
  const state = await Symmetric.create(psk, prologue);
  const ownStatic = x25519.getPublicKey(staticKey);
  const ownE = x25519.getPublicKey(ephemeralKey);
  const dh = x25519.getSharedSecret;
  let remote;
  if (initiator) {
    await state.mixEphemeral(ownE);
    await writeRecord(stream, concat(ownE, await state.encrypt(EMPTY)));
    const second = await exactRecord(stream, 192);
    const transcript = state.hash;
    const remoteE = second.subarray(0, 32);
    await state.mixEphemeral(remoteE);
    await state.mixKey(dh(ephemeralKey, remoteE));
    const remoteStatic = await state.decrypt(second.subarray(32, 80));
    await state.mixKey(dh(ephemeralKey, remoteStatic));
    remote = await checkIdentity(await state.decrypt(second.subarray(80)), remoteStatic, transcript, expect);

    const payload = await identityPayload(identity, ownStatic, state.hash);
    const third = await state.encrypt(ownStatic);
    await state.mixKey(dh(staticKey, remoteE));
    await state.mixPsk();
    await writeRecord(stream, concat(third, await state.encrypt(payload)));
  } else {
    const first = await exactRecord(stream, psk ? 48 : 32);
    const remoteE = first.subarray(0, 32);
    await state.mixEphemeral(remoteE);
    await state.decrypt(first.subarray(32));
    const payload = await identityPayload(identity, ownStatic, state.hash);
    await state.mixEphemeral(ownE);
    await state.mixKey(dh(ephemeralKey, remoteE));
    const second = await state.encrypt(ownStatic);
    await state.mixKey(dh(staticKey, remoteE));
    await writeRecord(stream, concat(ownE, second, await state.encrypt(payload)));

    const third = await exactRecord(stream, 160);
    const transcript = state.hash;
    const remoteStatic = await state.decrypt(third.subarray(0, 48));
    await state.mixKey(dh(ephemeralKey, remoteStatic));
    await state.mixPsk();
    let identityPayloadBytes;
    try {
      identityPayloadBytes = await state.decrypt(third.subarray(48));
    } catch (error) {
      // The payload is the first thing sealed with the code-derived key.
      throw psk ? new WrongCodeError() : error;
    }
    remote = await checkIdentity(identityPayloadBytes, remoteStatic, transcript, expect);
  }

  // WebCrypto forbids an empty raw HKDF key. HMAC over an empty input
  // is represented by 32 zero bytes only when it is the HMAC key, so
  // Noise Split uses the extract/expand construction for the empty IKM.
  const prk = await hmac(state.chain, EMPTY);
  const firstKey = await hmac(prk, Uint8Array.of(1));
  const secondKey = await hmac(prk, concat(firstKey, Uint8Array.of(2)));
  const forward = await Cipher.from(firstKey);
  const reverse = await Cipher.from(secondKey);
  if (initiator) {
    let confirmation;
    try {
      confirmation = await reverse.apply("decrypt", await exactRecord(stream, CONFIRM.length + 16));
    } catch (error) {
      // With a wrong code the holder hangs up instead of confirming.
      throw psk ? new WrongCodeError() : error;
    }
    if (!equal(confirmation, CONFIRM)) throw psk ? new WrongCodeError() : new Error("Noise key confirmation failed");
  } else {
    await writeRecord(stream, await reverse.apply("encrypt", CONFIRM));
  }
  const tx = initiator ? forward : reverse;
  const rx = initiator ? reverse : forward;
  let sendChain = Promise.resolve();
  return {
    remote,
    handshakeHash: state.hash,
    info: stream.info,
    close: (error) => stream.close(error),
    send(bytes) {
      if (bytes.length > MAX_MESSAGE) {
        return Promise.reject(new Error("FileShare message too large"));
      }
      const run = sendChain.then(async () => {
        let offset = 0;
        do {
          const end = Math.min(offset + MAX_PAYLOAD, bytes.length);
          const plain = concat(Uint8Array.of(Number(end < bytes.length)), bytes.subarray(offset, end));
          await writeRecord(stream, await tx.apply("encrypt", plain));
          offset = end;
        } while (offset < bytes.length);
      });
      sendChain = run.catch(() => {});
      return run;
    },
    async recv() {
      const parts = [];
      let total = 0;
      for (;;) {
        const plain = await rx.apply("decrypt", await readRecord(stream));
        if (!plain.length) throw new Error("Empty Noise transport record");
        const flag = plain[0];
        if ((flag !== 0 && flag !== 1) || (flag === 1 && plain.length === 1)) {
          throw new Error("Invalid Noise transport record flag");
        }
        total += plain.length - 1;
        if (total > MAX_MESSAGE || parts.length >= 256) throw new Error("FileShare message too large");
        parts.push(plain.subarray(1));
        if (flag === 0) return concat(...parts);
      }
    },
  };
}

async function hmac(keyBytes, bytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes));
}
