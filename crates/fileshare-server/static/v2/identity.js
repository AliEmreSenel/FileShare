import { compare, concat, peerId, random, utf8 } from "./bytes.js";
import { blake3, ed25519 } from "./vendor.js";
import { words } from "./words.js";

let webCryptoEd25519;

async function supportsWebCryptoEd25519() {
  if (webCryptoEd25519 !== undefined) return webCryptoEd25519;
  try {
    await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    webCryptoEd25519 = true;
  } catch {
    webCryptoEd25519 = false;
  }
  return webCryptoEd25519;
}

export function identityFromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new Error("Ed25519 seed must be 32 bytes");
  }
  return { publicKey: ed25519.getPublicKey(seed), seed: new Uint8Array(seed) };
}

export async function newIdentity() {
  if (await supportsWebCryptoEd25519()) {
    const { publicKey, privateKey } = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    return { publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", publicKey)), privateKey };
  }
  return identityFromSeed(random(32));
}

export async function sign(identity, bytes) {
  if (identity.privateKey) {
    return new Uint8Array(await crypto.subtle.sign("Ed25519", identity.privateKey, bytes));
  }
  if (identity.seed) {
    return ed25519.sign(bytes, identity.seed);
  }
  throw new Error("Identity cannot sign");
}

export async function verify(publicKey, signature, bytes) {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  if (await supportsWebCryptoEd25519()) {
    try {
      const key = await crypto.subtle.importKey("raw", publicKey, "Ed25519", false, ["verify"]);
      return await crypto.subtle.verify("Ed25519", key, signature, bytes);
    } catch {
      return false;
    }
  }
  return ed25519.verify(signature, bytes, publicKey);
}

export function derive(context, bytes) {
  return blake3(bytes, { context: utf8(context) });
}

export function sas(a, b) {
  const keys = compare(a, b) <= 0 ? concat(a, b) : concat(b, a);
  return Array.from(derive("fileshare v2 sas", keys).subarray(0, 5), (index) => words[index]).join(" ");
}

export function fingerprint(key) {
  return peerId(derive("fileshare v2 fingerprint", key).subarray(0, 10))
    .toUpperCase().match(/.{4}/g).join("-");
}

// Browsers without WebCrypto Ed25519 sign with a raw seed. It is never
// stored as is: a non-extractable AES-GCM key (which, like a WebCrypto
// Ed25519 key, page script cannot read out) seals it in IndexedDB.
const SEAL_AAD = utf8("fileshare v2 device seed");

export async function sealIdentity(identity) {
  if (!identity.seed) return identity;
  const wrapKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = random(12);
  const sealed = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: SEAL_AAD }, wrapKey, identity.seed));
  return { publicKey: identity.publicKey, wrapKey, iv, sealed };
}

export async function openIdentity(stored) {
  if (!stored.sealed) return stored;
  const seed = new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: stored.iv, additionalData: SEAL_AAD }, stored.wrapKey, stored.sealed));
  const identity = identityFromSeed(seed);
  if (compare(identity.publicKey, stored.publicKey) !== 0) throw new Error("Stored device key is damaged");
  return identity;
}

function openDeviceDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("fileshare-v2", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("device");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

export async function loadIdentity() {
  const candidate = await sealIdentity(await newIdentity());
  const db = await openDeviceDb();
  try {
    // The read and possible insert share one exclusive transaction, so two
    // tabs starting on a new origin agree on the same identity.
    const stored = await new Promise((resolve, reject) => {
      const transaction = db.transaction("device", "readwrite");
      const store = transaction.objectStore("device");
      const get = store.get("identity");
      let identity;
      get.onsuccess = () => {
        identity = get.result ?? candidate;
        if (!get.result) store.add(identity, "identity");
      };
      transaction.oncomplete = () => resolve(identity);
      transaction.onabort = () => reject(transaction.error ?? new Error("Device storage was interrupted"));
    });
    // Seeds saved in the clear by earlier versions are sealed now.
    if (stored.seed && !stored.privateKey) {
      const sealed = await sealIdentity(stored);
      await new Promise((resolve) => {
        const transaction = db.transaction("device", "readwrite");
        transaction.objectStore("device").put(sealed, "identity");
        transaction.oncomplete = resolve;
        transaction.onabort = resolve;
      });
    }
    return await openIdentity(stored);
  } finally {
    db.close();
  }
}
