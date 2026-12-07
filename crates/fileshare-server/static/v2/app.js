import {
  FileshareClient, collectDropSources, createDirectorySink, createMemorySink, triggerBrowserDownload,
} from "./client.js";
import { fingerprint, loadIdentity } from "./identity.js";

const $ = (id) => document.getElementById(id);

function formatBytes(value) {
  let n = Number(value ?? 0);
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let idx = 0;
  while (n >= 1024 && idx < units.length - 1) {
    n /= 1024;
    idx++;
  }
  return `${idx === 0 ? n : n.toFixed(1)} ${units[idx]}`;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const supportsDirPicker = typeof window.showDirectoryPicker === "function";
const rendezvousUrl = `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/v2/ws`;

const state = {
  client: null,
  selectedSources: [],
  activeCode: null,
  transfers: new Map(),
  hashing: null,
};

function setBanner(kind, text) {
  const banner = $("banner");
  if (!text) {
    banner.className = "banner hidden";
    banner.textContent = "";
    return;
  }
  banner.className = `banner ${kind}`;
  banner.textContent = text;
}

function setRendezvousBadge(online, label) {
  const badge = $("rv-status");
  badge.className = `pill ${online ? "ok" : "warn"}`;
  badge.textContent = label ?? (online ? "Relay & Signalling Online" : "Connecting…");
}

function renderSelectedFiles() {
  const box = $("send-preview");
  const list = $("send-file-list");
  const totalEl = $("send-total");
  list.replaceChildren();
  if (!state.selectedSources.length) {
    box.classList.add("hidden");
    $("send-btn").disabled = true;
    return;
  }
  box.classList.remove("hidden");
  let total = 0;
  for (const item of state.selectedSources) {
    const size = Number(item.file.size ?? 0);
    total += size;
    const row = el("div", "file-row");
    row.append(el("span", "file-path", item.path), el("span", "file-size", formatBytes(size)));
    list.append(row);
  }
  totalEl.textContent = `${state.selectedSources.length} ${state.selectedSources.length === 1 ? "file" : "files"} · ${formatBytes(total)}`;
  $("send-btn").disabled = !$("target-code").value.trim() || !state.client;
}

function setSelectedSources(sources) {
  const seen = new Set();
  const deduped = [];
  for (const src of sources) {
    const path = (src.path || src.file?.name || "").replace(/^\/+/, "");
    if (!path || seen.has(path)) continue;
    seen.add(path);
    deduped.push({ path, file: src.file });
  }
  state.selectedSources = deduped;
  renderSelectedFiles();
}

function renderTransfers() {
  const offersHost = $("incoming-offers");
  const listHost = $("transfers-list");
  offersHost.replaceChildren();
  listHost.replaceChildren();

  const items = Array.from(state.transfers.values()).sort((a, b) => (a.role === b.role ? 0 : 0));
  let offerCount = 0;
  let transferCount = 0;

  for (const t of items) {
    if (t.role === "Receiver" && t.status === "AwaitingDecision") {
      offerCount++;
      offersHost.append(renderOfferCard(t));
    } else {
      transferCount++;
      listHost.append(renderTransferCard(t));
    }
  }

  $("offers-empty").classList.toggle("hidden", offerCount > 0);
  $("transfers-empty").classList.toggle("hidden", transferCount > 0);
}

function renderOfferCard(t) {
  const card = el("div", "card offer-card");
  const top = el("div", "card-head");
  const title = el("div", "card-title", t.peerName ? `${t.peerName} wants to send files` : "Incoming transfer offer");
  const pathBadge = el("span", "pill muted", t.paths[0] || "Direct");
  top.append(title, pathBadge);
  card.append(top);

  const meta = el("div", "meta-grid");
  const sasBox = el("div", "meta-item");
  sasBox.append(el("span", "meta-label", "Verification Words (SAS)"), el("strong", "sas-words", t.sas));
  const fpBox = el("div", "meta-item");
  fpBox.append(el("span", "meta-label", "Sender Fingerprint"), el("code", "mono", t.peerFingerprint));
  meta.append(sasBox, fpBox);
  card.append(meta);

  if (t.message) {
    card.append(el("div", "note-box", t.message));
  }

  const filesWrap = el("div", "file-table");
  const checkboxes = new Map();
  for (const f of t.files) {
    const row = el("label", "file-row selectable");
    const check = document.createElement("input");
    check.type = "checkbox";
    check.checked = true;
    checkboxes.set(f.index, check);
    row.append(check, el("span", "file-path", f.path), el("span", "file-size", formatBytes(f.size)));
    filesWrap.append(row);
  }
  card.append(filesWrap);

  const summary = el(
    "div",
    "offer-total",
    `${t.files.length} ${t.files.length === 1 ? "file" : "files"} · Total ${formatBytes(t.bytesTotal)}`
  );
  card.append(summary);

  const actions = el("div", "actions");
  const pickedIndices = () => Array.from(checkboxes.entries())
    .filter(([, box]) => box.checked)
    .map(([index]) => index);

  if (supportsDirPicker) {
    const saveBtn = el("button", "btn primary", "Save to Folder…");
    saveBtn.type = "button";
    saveBtn.addEventListener("click", async () => {
      const files = pickedIndices();
      if (!files.length) {
        setBanner("error", "Select at least one file to accept.");
        return;
      }
      try {
        const dirHandle = await window.showDirectoryPicker({ mode: "readwrite" });
        setBanner();
        await state.client.acceptTransfer(t.id, {
          files,
          sink: createDirectorySink(dirHandle),
        });
      } catch (err) {
        if (err?.name !== "AbortError") {
          setBanner("error", err?.message || "Could not open destination folder");
        }
      }
    });
    actions.append(saveBtn);
  }

  const dlBtn = el("button", supportsDirPicker ? "btn secondary" : "btn primary",
    supportsDirPicker ? "Download in Browser" : "Accept & Download");
  dlBtn.type = "button";
  dlBtn.addEventListener("click", async () => {
    const files = pickedIndices();
    if (!files.length) {
      setBanner("error", "Select at least one file to accept.");
      return;
    }
    try {
      setBanner();
      await state.client.acceptTransfer(t.id, {
        files,
        sink: createMemorySink((_idx, entry, blob) => {
          triggerBrowserDownload(blob, entry.path);
        }),
      });
    } catch (err) {
      setBanner("error", err?.message || "Could not accept transfer");
    }
  });
  actions.append(dlBtn);

  const rejectBtn = el("button", "btn danger", "Decline");
  rejectBtn.type = "button";
  rejectBtn.addEventListener("click", () => state.client.rejectTransfer(t.id, "declined in browser"));
  actions.append(rejectBtn);

  card.append(actions);
  return card;
}

function transferStatusLabel(t) {
  if (t.status === "Active" && t.pausedLocal) return "Paused";
  if (t.status === "Active" && t.pausedRemote) return "Paused by peer";
  if (t.status === "Active") return t.role === "Sender" ? "Sending" : "Receiving";
  if (t.status === "Offered") return "Waiting for receiver to accept";
  if (t.status === "Completed") return "Completed";
  if (t.status === "Cancelled") return t.reason ? `Cancelled (${t.reason})` : "Cancelled";
  if (t.status === "Rejected") return t.reason ? `Declined (${t.reason})` : "Declined";
  if (t.status === "Failed") return t.reason ? `Failed: ${t.reason}` : "Failed";
  return t.status;
}

function renderTransferCard(t) {
  const card = el("div", "card transfer-card");
  const head = el("div", "card-head");
  const title = el("div", "card-title", `${t.role === "Sender" ? "Sending" : "Receiving"} · ${t.files.length} ${t.files.length === 1 ? "file" : "files"}`);
  const badgeClass = t.status === "Completed" ? "ok"
    : ["Cancelled", "Rejected", "Failed"].includes(t.status) ? "warn" : "active";
  const badge = el("span", `pill ${badgeClass}`, transferStatusLabel(t));
  head.append(title, badge);
  card.append(head);

  const meta = el("div", "transfer-meta");
  meta.append(
    el("span", "mono small", `SAS: ${t.sas}`),
    el("span", "small muted", t.paths[0] || (t.status === "Completed" ? "Done" : "Reconnecting…")),
  );
  card.append(meta);

  const pct = t.bytesTotal > 0 ? Math.min(100, Math.round((t.bytesDone / t.bytesTotal) * 1000) / 10) : (t.status === "Completed" ? 100 : 0);
  const track = el("div", "progress-track");
  const fill = el("div", "progress-fill");
  fill.style.width = `${pct}%`;
  track.append(fill);
  card.append(track);

  card.append(el("div", "progress-caption", `${formatBytes(t.bytesDone)} / ${formatBytes(t.bytesTotal)} (${pct.toFixed(1)}%)`));

  const fileList = el("div", "file-table compact");
  for (const f of t.files) {
    if (!f.accepted && t.status !== "Offered") continue;
    const row = el("div", "file-row");
    const status = f.complete ? "Done" : `${formatBytes(f.bytesDone)} / ${formatBytes(f.size)}`;
    row.append(el("span", "file-path", f.path), el("span", "file-size", status));
    fileList.append(row);
  }
  card.append(fileList);

  if (t.status === "Offered" || t.status === "Active") {
    const actions = el("div", "actions");
    if (t.status === "Active") {
      const pauseBtn = el("button", "btn secondary", t.pausedLocal ? "Resume" : "Pause");
      pauseBtn.type = "button";
      pauseBtn.addEventListener("click", () => {
        if (t.pausedLocal) state.client.resumeTransfer(t.id);
        else state.client.pauseTransfer(t.id);
      });
      actions.append(pauseBtn);
    }
    const cancelBtn = el("button", "btn danger", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.addEventListener("click", () => state.client.cancelTransfer(t.id, "cancelled by user"));
    actions.append(cancelBtn);
    card.append(actions);
  }
  return card;
}

async function generateReceiveCode() {
  if (!state.client) return;
  $("new-code-btn").disabled = true;
  $("receive-code").textContent = "Generating…";
  try {
    const slot = await state.client.createCode(10 * 60_000, state.activeCode?.nameplate);
    state.activeCode = slot;
    $("receive-code").textContent = slot.code;
    $("copy-code-btn").disabled = false;
    setBanner();
  } catch (err) {
    $("receive-code").textContent = "Unavailable";
    setBanner("error", err?.message || "Failed to claim pairing code");
  } finally {
    $("new-code-btn").disabled = false;
  }
}

async function handleSend() {
  const code = $("target-code").value.trim();
  if (!code || !state.selectedSources.length || !state.client) return;
  const btn = $("send-btn");
  btn.disabled = true;
  btn.textContent = "Connecting…";
  setBanner();
  try {
    const peer = await state.client.pairWithCode(code);
    btn.textContent = "Preparing hashes…";
    await state.client.sendFiles(peer, state.selectedSources, {
      message: $("send-note").value.trim() || null,
      onHashProgress: (done, total) => {
        if (total > 0) {
          btn.textContent = `Hashing ${Math.min(100, Math.round((done / total) * 100))}%…`;
        }
      },
    });
    setSelectedSources([]);
    $("send-note").value = "";
    switchTab("receive");
  } catch (err) {
    setBanner("error", err?.message || "Send failed");
  } finally {
    btn.textContent = "Send Transfer";
    btn.disabled = !state.selectedSources.length || !$("target-code").value.trim();
  }
}

function switchTab(tab) {
  for (const btn of document.querySelectorAll("[data-tab]")) {
    btn.classList.toggle("active", btn.dataset.tab === tab);
  }
  for (const panel of document.querySelectorAll("[data-panel]")) {
    panel.classList.toggle("hidden", panel.dataset.panel !== tab);
  }
}

function bindUI() {
  for (const btn of document.querySelectorAll("[data-tab]")) {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  }

  $("pick-files-btn").addEventListener("click", () => $("file-input").click());
  $("pick-folder-btn").addEventListener("click", () => $("folder-input").click());
  $("clear-files-btn").addEventListener("click", () => setSelectedSources([]));

  $("file-input").addEventListener("change", (event) => {
    const files = Array.from(event.target.files ?? []);
    setSelectedSources(files.map((file) => ({ path: file.name, file })));
    event.target.value = "";
  });

  $("folder-input").addEventListener("change", (event) => {
    const files = Array.from(event.target.files ?? []);
    setSelectedSources(files.map((file) => ({ path: file.webkitRelativePath || file.name, file })));
    event.target.value = "";
  });

  const dropZone = $("drop-zone");
  dropZone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dropZone.classList.add("drag");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag"));
  dropZone.addEventListener("drop", async (event) => {
    event.preventDefault();
    dropZone.classList.remove("drag");
    try {
      const sources = await collectDropSources(event.dataTransfer);
      setSelectedSources(sources);
    } catch (err) {
      setBanner("error", err?.message || "Could not read dropped items");
    }
  });

  $("target-code").addEventListener("input", () => {
    $("send-btn").disabled = !state.selectedSources.length || !$("target-code").value.trim() || !state.client;
  });
  $("send-btn").addEventListener("click", handleSend);

  $("new-code-btn").addEventListener("click", generateReceiveCode);
  $("copy-code-btn").addEventListener("click", async () => {
    if (!state.activeCode) return;
    await navigator.clipboard.writeText(state.activeCode.code);
    const btn = $("copy-code-btn");
    btn.textContent = "Copied";
    setTimeout(() => { btn.textContent = "Copy Code"; }, 1600);
  });

  const params = new URLSearchParams(location.search);
  const prefill = params.get("code");
  if (prefill) {
    $("target-code").value = prefill;
    switchTab("send");
  }
}

async function boot() {
  bindUI();
  try {
    const identity = await loadIdentity();
    $("device-fp").textContent = fingerprint(identity.publicKey);
    const client = new FileshareClient(identity, { rendezvousUrl });
    state.client = client;
    client.on((event) => {
      if (event.type === "rendezvous") {
        setRendezvousBadge(event.online, event.online ? "Relay & Signalling Online" : "Reconnecting…");
      } else if (event.type === "transferUpdated" || event.type === "offerReceived") {
        if (event.transfer) {
          state.transfers.set(event.transfer.id, event.transfer);
          renderTransfers();
        }
      } else if (event.type === "codeDisabled") {
        if (state.activeCode?.nameplate === event.nameplate) {
          state.activeCode = null;
          $("receive-code").textContent = "Code disabled (too many attempts)";
        }
      } else if (event.type === "warning") {
        setBanner("warn", event.message);
      }
    });
    await client.connect();
    await generateReceiveCode();
    renderSelectedFiles();
    renderTransfers();
  } catch (err) {
    setRendezvousBadge(false, "Offline");
    setBanner("error", err?.message || "Failed to initialize peer client");
  }
}

boot();
