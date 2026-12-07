import { compare, concat, peerId, utf8 } from "./bytes.js";
import { blake3 } from "./vendor.js";
import { words } from "./words.js";

export async function newIdentity() {
  const { publicKey, privateKey } = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
  return { publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", publicKey)), privateKey };
}

export async function sign(identity, bytes) {
  return new Uint8Array(await crypto.subtle.sign("Ed25519", identity.privateKey, bytes));
}

export async function verify(publicKey, signature, bytes) {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  const key = await crypto.subtle.importKey("raw", publicKey, "Ed25519", false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, signature, bytes);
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

export async function loadIdentity() {
  const candidate = await newIdentity();
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open("fileshare-v2", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("device");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    // The read and possible insert share one exclusive transaction, so two
    // tabs starting on a new origin agree on the same identity.
    return await new Promise((resolve, reject) => {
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
  } finally {
    db.close();
  }
}
