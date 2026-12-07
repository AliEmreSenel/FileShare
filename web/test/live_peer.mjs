import fs from "node:fs/promises";
import path from "node:path";

import { newIdentity } from "../../crates/fileshare-server/static/v2/identity.js";
import { FileshareClient } from "../../crates/fileshare-server/static/v2/client.js";
import { checkedPath } from "../../crates/fileshare-server/static/v2/wire.js";

function parseArgs(argv) {
  const [mode, ...rest] = argv;
  const opts = { mode };
  for (let i = 0; i < rest.length; i += 2) {
    const key = rest[i].replace(/^--/, "");
    opts[key] = rest[i + 1];
  }
  return opts;
}

function emit(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function createNodeFsSink(baseDir) {
  const root = path.resolve(baseDir);
  const handles = new Map();
  return {
    async open(fileIndex, entry) {
      const rel = checkedPath(entry.path);
      const target = path.resolve(root, rel);
      if (target !== root && !target.startsWith(`${root}${path.sep}`)) {
        throw new Error(`Unsafe target path: ${rel}`);
      }
      await fs.mkdir(path.dirname(target), { recursive: true });
      const fh = await fs.open(target, "w+");
      handles.set(fileIndex, { fh, chain: Promise.resolve() });
    },
    writeChunk(fileIndex, _chunkIndex, offset, data) {
      const state = handles.get(fileIndex);
      if (!state) return Promise.reject(new Error("File not open"));
      const run = state.chain.then(() => state.fh.write(data, 0, data.length, Number(offset)));
      state.chain = run.catch(() => {});
      return run;
    },
    async finishFile(fileIndex, entry) {
      const state = handles.get(fileIndex);
      if (!state) throw new Error("File not open");
      await state.chain;
      await state.fh.close();
      handles.delete(fileIndex);
      return { path: entry.path, size: Number(entry.size) };
    },
    async abortFile(fileIndex, entry) {
      const state = handles.get(fileIndex);
      if (!state) return;
      handles.delete(fileIndex);
      try { await state.chain; } catch {}
      try { await state.fh.close(); } catch {}
      const target = path.resolve(root, checkedPath(entry.path));
      try { await fs.unlink(target); } catch {}
    },
  };
}

async function runReceive(opts) {
  const identity = await newIdentity();
  const client = new FileshareClient(identity, {
    rendezvousUrl: opts.url,
    name: "JS Interop Peer",
    rtc: false,
    chunkSize: 4096,
    tickMs: 50,
  });

  const done = new Promise((resolve, reject) => {
    const off = client.on(async (event) => {
      try {
        if (event.type === "offerReceived") {
          const t = event.transfer;
          emit({
            event: "offer",
            id: t.id,
            sas: t.sas,
            message: t.message,
            files: t.files.map((f) => ({ path: f.path, size: f.size })),
          });
          await client.acceptTransfer(t.id, { sink: createNodeFsSink(opts.out) });
        } else if (event.type === "transferUpdated" && event.transfer.status === "Completed") {
          emit({ event: "completed", id: event.transfer.id, sas: event.transfer.sas });
          off();
          resolve();
        } else if (event.type === "transferUpdated" && event.transfer.status === "Failed") {
          off();
          reject(new Error(event.transfer.reason || "Transfer failed"));
        }
      } catch (err) {
        off();
        reject(err);
      }
    });
  });

  await client.connect();
  const slot = await client.createCode(60_000);
  emit({ event: "ready", code: slot.code, peer: client.peer });
  await done;
  await new Promise((resolve) => setTimeout(resolve, 150));
  client.close();
}

async function runSend(opts) {
  const identity = await newIdentity();
  const client = new FileshareClient(identity, {
    rendezvousUrl: opts.url,
    name: "JS Interop Sender",
    rtc: false,
    chunkSize: 4096,
    tickMs: 50,
  });

  const manifestSpecs = JSON.parse(opts.files);
  const sources = [];
  for (const spec of manifestSpecs) {
    const bytes = new Uint8Array(await fs.readFile(spec.diskPath));
    sources.push({ path: spec.relPath, file: bytes });
  }

  await client.connect();
  const peer = await client.pairWithCode(opts.code);
  emit({ event: "paired", peer });

  const done = new Promise((resolve, reject) => {
    const off = client.on((event) => {
      if (event.type === "transferUpdated" && event.transfer.status === "Completed") {
        emit({ event: "completed", id: event.transfer.id, sas: event.transfer.sas });
        off();
        resolve();
      } else if (event.type === "transferUpdated" && ["Failed", "Cancelled", "Rejected"].includes(event.transfer.status)) {
        off();
        reject(new Error(`Transfer ended with ${event.transfer.status}: ${event.transfer.reason || ""}`));
      }
    });
  });

  const id = await client.sendFiles(peer, sources, {
    chunkSize: 4096,
    message: opts.message ?? "hello from js",
  });
  emit({ event: "offered", id });
  await done;
  client.close();
}

const opts = parseArgs(process.argv.slice(2));
if (opts.mode === "receive") {
  await runReceive(opts);
} else if (opts.mode === "send") {
  await runSend(opts);
} else {
  throw new Error(`Unknown mode: ${opts.mode}`);
}
