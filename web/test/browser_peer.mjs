// Runs inside headless Chromium from crates/fileshare-webrtc/tests/browser.rs.
// It drives the real v2 browser client, with WebRTC enabled, against a native
// Node. Progress goes back to the test server as JSON on POST /report.
import { FileshareClient, createMemorySink } from "/static/v2/client.js";
import { newIdentity } from "/static/v2/identity.js";

const params = new URLSearchParams(location.hash.slice(1));
const mode = params.get("mode");

function report(message) {
  return fetch("/report", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(message),
  }).catch(() => {});
}

function toHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Must match `payload()` in tests/browser.rs.
function payload(seed, size) {
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) out[i] = (Math.imul(i, seed) >>> 5) & 0xff;
  return out;
}

function transferFailed(transfer) {
  return ["Failed", "Cancelled", "Rejected"].includes(transfer.status);
}

async function receive(client) {

  const pending = [];
  const received = [];
  const dropAt = Number(params.get("dropAt") ?? 0);
  let drops = 0;
  client.on((event) => {
    if (event.type === "offerReceived") {
      const transfer = event.transfer;
      report({
        event: "offer",
        sas: transfer.sas,
        message: transfer.message,
        files: transfer.files.map((f) => ({ path: f.path, size: Number(f.size) })),
      });
      const sink = createMemorySink((_index, entry, blob) => {
        pending.push((async () => {
          received.push({ path: entry.path, hex: toHex(new Uint8Array(await blob.arrayBuffer())) });
        })());
      });
      client.acceptTransfer(transfer.id, { sink }).catch((error) => report({ event: "error", message: String(error?.message ?? error) }));
    } else if (event.type === "transferUpdated" && event.transfer.status === "Completed") {
      Promise.all(pending).then(() => report({ event: "completed", files: received, drops }));
    } else if (dropAt && event.type === "transferUpdated" && event.transfer.status === "Active"
      && drops === 0 && Number(event.transfer.bytesDone) >= dropAt) {
      // Cut every link mid-transfer; the transfer must pick up where it was.
      drops += 1;
      report({ event: "dropped", bytesDone: Number(event.transfer.bytesDone) });
      for (const list of client.sessions.values()) {
        for (const sess of [...list]) sess.close(new Error("test: link dropped"));
      }
    } else if (event.type === "transferUpdated" && transferFailed(event.transfer)) {
      report({ event: "failed", status: event.transfer.status, reason: event.transfer.reason ?? null });
    }
  });
  await client.connect();
  const slot = await client.createCode(60_000);
  report({ event: "ready", code: slot.code, peer: client.peer });
}

async function send(client, code) {
  await client.connect();
  const peer = await client.pairWithCode(code);
  // `peer` is the remote peer that answered the code; `self` is this browser.
  report({ event: "paired", peer, self: client.peer });
  const done = new Promise((resolve, reject) => {
    const off = client.on((event) => {
      if (event.type === "transferUpdated" && event.transfer.status === "Completed") {
        off();
        resolve();
      } else if (event.type === "transferUpdated" && transferFailed(event.transfer)) {
        off();
        reject(new Error(`Transfer ended with ${event.transfer.status}: ${event.transfer.reason ?? ""}`));
      }
    });
  });
  const id = await client.sendFiles(peer, [
    { path: "bundle/big.bin", file: payload(29, 150_000) },
    { path: "bundle/nested/note.txt", file: new TextEncoder().encode("hello from the browser") },
  ], { chunkSize: 4096, message: "browser to native" });
  report({ event: "offered", id });
  await done;
  report({ event: "completed", id });
}

async function main() {
  const identity = await newIdentity();
  const client = new FileshareClient(identity, {
    rendezvousUrl: `ws://${location.host}/v2/ws`,
    // rtc=0: no WebRTC, so the server relay is the only path.
    rtc: params.get("rtc") !== "0",
    name: "Browser Interop Peer",
    chunkSize: 4096,
    tickMs: 50,
  });
  try {
    if (mode === "receive") await receive(client);
    else if (mode === "send") await send(client, params.get("code"));
    else throw new Error(`unknown mode: ${mode}`);
  } catch (error) {
    report({ event: "error", message: String(error?.message ?? error) });
  }
}

main();
