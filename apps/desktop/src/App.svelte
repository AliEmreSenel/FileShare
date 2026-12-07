<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Sidebar from './components/Sidebar.svelte';
  import HomeView from './components/HomeView.svelte';
  import ReceiveView from './components/ReceiveView.svelte';
  import TransfersView from './components/TransfersView.svelte';
  import SettingsView from './components/SettingsView.svelte';
  import OfferSheet from './components/OfferSheet.svelte';
  import SendModal from './components/SendModal.svelte';
  import ContactDetailSheet from './components/ContactDetailSheet.svelte';
  import ToastStack from './components/ToastStack.svelte';
  import {
    api,
    listenBackendEvents,
    listenDeepLinks,
    listenDragDrop,
    listenTraySend,
    pickFilesOrFolders,
  } from './lib/api';
  import type {
    BackendEvent,
    GuiStatus,
    PeerEntry,
    PeerRecord,
    SpeedSample,
    ToastItem,
    TransferSummary,
    ViewTab,
  } from './lib/types';

  let activeTab: ViewTab = 'home';
  let status: GuiStatus | null = null;
  let peers: PeerEntry[] = [];
  let nearby: PeerRecord[] = [];
  let transfers: TransferSummary[] = [];
  let onlinePeerIds = new Set<string>();
  let speeds: Record<string, SpeedSample> = {};

  let activeOffer: TransferSummary | null = null;
  let sendModalOpen = false;
  let sendInitialPaths: string[] = [];
  let sendInitialRecipient: string | null = null;
  let selectedContact: PeerEntry | null = null;

  let isDraggingFiles = false;
  let draggedOverPeerId: string | null = null;

  let toasts: ToastItem[] = [];
  let nextToastId = 1;
  let unsubs: (() => void)[] = [];
  let nearbyTimer: ReturnType<typeof setInterval> | null = null;

  function notify(tone: 'info' | 'success' | 'error', message: string) {
    const id = nextToastId++;
    toasts = [...toasts, { id, tone, message }];
    setTimeout(() => dismissToast(id), 4800);
  }

  function dismissToast(id: number) {
    toasts = toasts.filter((t) => t.id !== id);
  }

  async function refreshAll() {
    try {
      const [st, pr, tx] = await Promise.all([
        api.getStatus(),
        api.listPeers(),
        api.listTransfers(),
      ]);
      status = st;
      peers = pr;
      transfers = tx;
      // Show the most recent pending incoming offer automatically if none is currently open.
      if (!activeOffer) {
        const pending = tx.find((t) => t.status === 'AwaitingDecision');
        if (pending) activeOffer = pending;
      } else {
        const refreshed = tx.find((t) => t.id === activeOffer!.id);
        if (!refreshed || refreshed.status !== 'AwaitingDecision') {
          activeOffer = null;
        } else {
          activeOffer = refreshed;
        }
      }
    } catch (e) {
      notify('error', `Failed to load FileShare state: ${String(e)}`);
    }
  }

  async function refreshNearby() {
    try {
      nearby = await api.listNearbyPeers();
    } catch {
      // Discovery backend may be off; ignore quietly.
    }
  }

  function updateSpeedSample(id: string, bytesDone: number) {
    const now = Date.now();
    const prev = speeds[id];
    if (!prev) {
      speeds = { ...speeds, [id]: { lastBytes: bytesDone, lastAtMs: now, bytesPerSec: 0 } };
      return;
    }
    const dt = (now - prev.lastAtMs) / 1000;
    if (dt < 0.25) return;
    const delta = Math.max(0, bytesDone - prev.lastBytes);
    const inst = delta / dt;
    const smoothed = prev.bytesPerSec === 0 ? inst : prev.bytesPerSec * 0.6 + inst * 0.4;
    speeds = {
      ...speeds,
      [id]: { lastBytes: bytesDone, lastAtMs: now, bytesPerSec: smoothed },
    };
  }

  function upsertTransfer(summary: TransferSummary) {
    const idx = transfers.findIndex((t) => t.id === summary.id);
    if (idx === -1) {
      transfers = [summary, ...transfers];
    } else {
      const next = [...transfers];
      next[idx] = summary;
      transfers = next;
    }
    updateSpeedSample(summary.id, summary.bytes_done);
  }

  function handleBackendEvent(ev: BackendEvent) {
    switch (ev.type) {
      case 'offer_received':
        upsertTransfer(ev.transfer);
        activeOffer = ev.transfer;
        void api.listPeers().then((p) => (peers = p)).catch(() => {});
        break;
      case 'transfer_updated':
        upsertTransfer(ev.transfer);
        if (activeOffer && activeOffer.id === ev.transfer.id && ev.transfer.status !== 'AwaitingDecision') {
          activeOffer = null;
        }
        break;
      case 'progress':
        transfers = transfers.map((t) =>
          t.id === ev.id ? { ...t, bytes_done: ev.bytes_done, bytes_total: ev.bytes_total } : t
        );
        updateSpeedSample(ev.id, ev.bytes_done);
        break;
      case 'file_completed':
        void api.getTransfer(ev.id).then(upsertTransfer).catch(() => {});
        break;
      case 'session_up': {
        const next = new Set(onlinePeerIds);
        next.add(ev.peer);
        onlinePeerIds = next;
        break;
      }
      case 'session_down': {
        const next = new Set(onlinePeerIds);
        next.delete(ev.peer);
        onlinePeerIds = next;
        break;
      }
      case 'warning':
        notify('info', ev.message);
        break;
    }
  }

  async function handleDeepLinkUri(uri: string) {
    try {
      const peerId = await api.importQr(uri);
      notify('success', `Imported link for contact ${peerId.slice(0, 10)}…`);
      peers = await api.listPeers();
      activeTab = 'home';
    } catch (e) {
      notify('error', `Could not process deep link: ${String(e)}`);
    }
  }

  async function startSendPicker(directory = false, presetRecipient: string | null = null) {
    try {
      const picked = await pickFilesOrFolders(directory);
      if (!picked || picked.length === 0) return;
      sendInitialPaths = picked;
      sendInitialRecipient = presetRecipient;
      sendModalOpen = true;
    } catch (e) {
      notify('error', `Could not open picker: ${String(e)}`);
    }
  }

  function openSendForPeer(peerId: string) {
    void startSendPicker(false, peerId);
  }

  async function handleSendSubmit(to: string, paths: string[], message: string | null) {
    try {
      await api.sendFiles(to, paths, message);
      sendModalOpen = false;
      sendInitialPaths = [];
      sendInitialRecipient = null;
      notify('success', 'Transfer offer sent.');
      activeTab = 'transfers';
      transfers = await api.listTransfers();
      peers = await api.listPeers();
    } catch (e) {
      notify('error', `Failed to send: ${String(e)}`);
    }
  }

  async function handleAcceptOffer(id: string, files: number[], destDir: string) {
    try {
      await api.acceptTransfer(id, files, destDir);
      activeOffer = null;
      notify('success', 'Transfer accepted.');
      activeTab = 'transfers';
      transfers = await api.listTransfers();
    } catch (e) {
      notify('error', `Could not accept offer: ${String(e)}`);
    }
  }

  async function handleRejectOffer(id: string) {
    try {
      await api.rejectTransfer(id);
      activeOffer = null;
      notify('info', 'Transfer rejected.');
      transfers = await api.listTransfers();
    } catch (e) {
      notify('error', `Could not reject offer: ${String(e)}`);
    }
  }

  async function handleVerifyFromOffer(peerId: string) {
    try {
      await api.updatePeer({ peer: peerId, verified: true });
      peers = await api.listPeers();
      notify('success', 'Contact marked as verified.');
    } catch (e) {
      notify('error', `Could not mark verified: ${String(e)}`);
    }
  }

  async function handleAddNearbyPeer(rec: PeerRecord) {
    try {
      await api.addPeer(rec.peer, rec.addresses, rec.name);
      peers = await api.listPeers();
      notify('success', `Added ${rec.name || rec.peer.slice(0, 10)}.`);
    } catch (e) {
      notify('error', `Could not add nearby device: ${String(e)}`);
    }
  }

  function peerCardAtPoint(pos: { x: number; y: number }): string | null {
    const scale = window.devicePixelRatio || 1;
    // Try logical first, then scaled physical fallback.
    for (const [cx, cy] of [
      [pos.x, pos.y],
      [pos.x / scale, pos.y / scale],
    ]) {
      const el = document.elementFromPoint(cx, cy);
      const card = el?.closest<HTMLElement>('[data-peer-drop-id]');
      const pid = card?.dataset.peerDropId;
      if (pid) return pid;
    }
    return null;
  }

  onMount(async () => {
    await refreshAll();
    await refreshNearby();

    const pendingLinks = await api.takePendingDeepLinks().catch(() => []);
    for (const uri of pendingLinks) {
      await handleDeepLinkUri(uri);
    }
    const pendingShared = await api.takePendingSharedPaths().catch(() => []);
    if (pendingShared.length > 0) {
      sendInitialPaths = pendingShared;
      sendInitialRecipient = null;
      sendModalOpen = true;
    }

    unsubs.push(await listenBackendEvents(handleBackendEvent));
    unsubs.push(await listenDeepLinks((uri) => void handleDeepLinkUri(uri)));
    unsubs.push(await listenTraySend(() => void startSendPicker(false, null)));
    unsubs.push(
      await listenDragDrop((payload) => {
        if (payload.type === 'enter') {
          isDraggingFiles = true;
          draggedOverPeerId = peerCardAtPoint(payload.position);
        } else if (payload.type === 'over') {
          isDraggingFiles = true;
          draggedOverPeerId = peerCardAtPoint(payload.position);
        } else if (payload.type === 'leave') {
          isDraggingFiles = false;
          draggedOverPeerId = null;
        } else if (payload.type === 'drop') {
          const targetPeer = peerCardAtPoint(payload.position);
          isDraggingFiles = false;
          draggedOverPeerId = null;
          if (payload.paths.length > 0) {
            sendInitialPaths = payload.paths;
            sendInitialRecipient = targetPeer;
            sendModalOpen = true;
          }
        }
      })
    );

    nearbyTimer = setInterval(() => void refreshNearby(), 5000);
  });

  onDestroy(() => {
    for (const u of unsubs) u();
    if (nearbyTimer) clearInterval(nearbyTimer);
  });

  $: pendingOfferCount = transfers.filter((t) => t.status === 'AwaitingDecision').length;
  $: activeTransferCount = transfers.filter(
    (t) => t.status === 'Active' || t.status === 'Offered'
  ).length;
</script>

<div class="app-shell">
  <Sidebar
    {activeTab}
    {status}
    {activeTransferCount}
    {pendingOfferCount}
    onNavigate={(tab) => (activeTab = tab)}
    onStartSend={() => void startSendPicker(false, null)}
  />

  <main class="main-pane">
    {#if activeTab === 'home'}
      <HomeView
        {peers}
        {nearby}
        {onlinePeerIds}
        {draggedOverPeerId}
        {isDraggingFiles}
        onBigSend={() => void startSendPicker(false, null)}
        onBigSendFolder={() => void startSendPicker(true, null)}
        onSelectContact={(p) => (selectedContact = p)}
        onSendToPeer={openSendForPeer}
        onAddNearbyPeer={handleAddNearbyPeer}
        onOpenReceive={() => (activeTab = 'receive')}
      />
    {:else if activeTab === 'receive'}
      <ReceiveView
        onNotify={notify}
        onPeerAdded={async () => {
          peers = await api.listPeers();
        }}
      />
    {:else if activeTab === 'transfers'}
      <TransfersView
        {transfers}
        {speeds}
        onOpenOffer={(t) => (activeOffer = t)}
        onPause={(id) => void api.pauseTransfer(id).catch((e) => notify('error', String(e)))}
        onResume={(id) => void api.resumeTransfer(id).catch((e) => notify('error', String(e)))}
        onCancel={(id) => void api.cancelTransfer(id).catch((e) => notify('error', String(e)))}
        onRetry={(id) => void api.retryTransfer(id).catch((e) => notify('error', String(e)))}
        onRemove={(id) =>
          void api
            .removeTransfer(id)
            .then(() => {
              transfers = transfers.filter((t) => t.id !== id);
            })
            .catch((e) => notify('error', String(e)))}
      />
    {:else if activeTab === 'settings'}
      <SettingsView
        {status}
        onNotify={notify}
        onStatusUpdated={async () => {
          status = await api.getStatus();
        }}
      />
    {/if}
  </main>

  <nav class="mobile-tabbar" aria-label="Mobile navigation">
    {#each [
      ['home', 'Home'],
      ['receive', 'Receive'],
      ['transfers', 'Transfers'],
      ['settings', 'Settings'],
    ] as [id, label]}
      <button
        type="button"
        class="mobile-tab"
        class:active={activeTab === id}
        onclick={() => (activeTab = id as ViewTab)}
      >
        <span>{label}</span>
        {#if id === 'transfers' && (pendingOfferCount > 0 || activeTransferCount > 0)}
          <span class="mobile-badge">{pendingOfferCount || activeTransferCount}</span>
        {/if}
      </button>
    {/each}
  </nav>
</div>

{#if activeOffer}
  <OfferSheet
    offer={activeOffer}
    defaultDownloadDir={status?.download_dir ?? ''}
    onAccept={handleAcceptOffer}
    onReject={handleRejectOffer}
    onVerifyPeer={handleVerifyFromOffer}
    onClose={() => (activeOffer = null)}
  />
{/if}

{#if sendModalOpen}
  <SendModal
    initialPaths={sendInitialPaths}
    initialRecipient={sendInitialRecipient}
    {peers}
    {nearby}
    onSend={handleSendSubmit}
    onClose={() => {
      sendModalOpen = false;
      sendInitialPaths = [];
      sendInitialRecipient = null;
    }}
  />
{/if}

{#if selectedContact}
  <ContactDetailSheet
    contact={selectedContact}
    defaultDownloadDir={status?.download_dir ?? ''}
    onUpdated={async () => {
      peers = await api.listPeers();
      const updated = peers.find((p) => p.peer === selectedContact?.peer);
      if (updated) selectedContact = updated;
    }}
    onSendTo={openSendForPeer}
    onClose={() => (selectedContact = null)}
    onNotify={notify}
  />
{/if}

<ToastStack {toasts} onDismiss={dismissToast} />

<style>
  .mobile-tabbar {
    display: none;
  }

  @media (max-width: 760px) {
    .mobile-tabbar {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      background: var(--bg-surface);
      border-top: 1px solid var(--border-subtle);
      padding-bottom: env(safe-area-inset-bottom, 0px);
    }

    .mobile-tab {
      border: none;
      background: transparent;
      padding: 12px 6px;
      font-size: 12.5px;
      font-weight: 600;
      color: var(--text-secondary);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 5px;
    }

    .mobile-tab.active {
      color: var(--accent);
    }

    .mobile-badge {
      padding: 1px 6px;
      border-radius: 999px;
      font-size: 11px;
      background: var(--accent-soft);
      color: var(--accent);
    }
  }
</style>
