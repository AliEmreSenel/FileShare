<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Avatar from './components/Avatar.svelte';
  import Icon from './components/Icon.svelte';
  import TransferRow from './components/TransferRow.svelte';
  import OfferSheet from './components/OfferSheet.svelte';
  import SendSheet from './components/SendSheet.svelte';
  import AddSheet from './components/AddSheet.svelte';
  import ContactSheet from './components/ContactSheet.svelte';
  import SettingsSheet from './components/SettingsSheet.svelte';
  import RelaysSheet from './components/RelaysSheet.svelte';
  import ActivitySheet from './components/ActivitySheet.svelte';
  import ToastStack from './components/ToastStack.svelte';
  import Onboarding from './components/Onboarding.svelte';
  import { ONBOARDED_KEY, shouldOnboard } from './lib/onboarding';
  import ModuleActions from './components/ModuleActions.svelte';
  import { linkedBy, modules } from './lib/via';
  import {
    api,
    baseName,
    canPickFolder,
    isWeb,
    listenBackendEvents,
    listenConnection,
    listenDeepLinks,
    listenShared,
    listenDragDrop,
    listenTraySend,
    listenOpenOffer,
    pickFilesOrFolders,
  } from './lib/api';
  import type {
    BackendEvent,
    ConnectionState,
    GuiStatus,
    PeerEntry,
    PeerRecord,
    Person,
    ModuleAction,
    SpeedSample,
    ToastItem,
    TransferSummary,
  } from './lib/types';

  let status: GuiStatus | null = null;
  let peers: PeerEntry[] = [];
  let nearby: PeerRecord[] = [];
  let moduleTimer: ReturnType<typeof setTimeout> | undefined;
  let transfers: TransferSummary[] = [];
  let online = new Set<string>();
  let speeds: Record<string, SpeedSample> = {};
  /** The connection to `fileshared`, when it isn't fine. */
  let connection: Exclude<ConnectionState, 'back'> | null = null;

  let sheet:
    | { kind: 'send'; paths: string[]; to: Person | null }
    | { kind: 'add'; start?: 'menu' | 'mycode' | 'enter' | 'nearby' }
    | { kind: 'settings' }
    | { kind: 'relays' }
    | { kind: 'activity' }
    | { kind: 'contact'; person: Person }
    | { kind: 'offer'; id: string }
    | null = null;

  let onboarding = false;

  function finishOnboarding(add: 'mycode' | 'enter' | 'nearby' | null) {
    try {
      localStorage.setItem(ONBOARDED_KEY, '1');
    } catch {
      // Private browsing: it shows again next time, nothing worse.
    }
    onboarding = false;
    if (add) sheet = { kind: 'add', start: add };
  }

  let dragging = false;
  let dragOver: string | null = null;
  let toasts: ToastItem[] = [];
  let nextToast = 1;
  let unsubs: (() => void)[] = [];
  let timer: ReturnType<typeof setInterval> | null = null;

  function notify(tone: ToastItem['tone'], message: string) {
    const id = nextToast++;
    toasts = [...toasts, { id, tone, message }];
    setTimeout(() => (toasts = toasts.filter((t) => t.id !== id)), 4500);
  }

  // ---- people -------------------------------------------------------------

  function deviceName(p: PeerEntry): string {
    return p.name?.trim() || p.handle || `Device ${(p.peer ?? '').slice(0, 6)}`;
  }

  $: fromModules = $modules.flatMap((of) =>
    of.view.people.map<Person>((d) => ({
      key: d.to,
      kind: 'module',
      name: d.name,
      online: d.online,
      verified: false,
      module: { ...d, of },
    })),
  );
  $: people = buildPeople(peers, nearby, fromModules, online);

  function buildPeople(
    peers: PeerEntry[],
    nearby: PeerRecord[],
    fromModules: Person[],
    online: Set<string>
  ): Person[] {
    const near = new Set(nearby.map((r) => r.peer));
    const out = fromModules.filter((p) => p.module?.contact);
    for (const p of peers) {
      const key = p.peer ?? p.handle;
      if (!key || p.blocked) continue;
      // One that a module reaches shows once, as the module has it.
      if (p.peer && linkedBy(p.peer, $modules)) continue;
      out.push({
        key: `dev:${key}`,
        kind: 'device',
        name: deviceName(p),
        online: !!p.peer && (online.has(p.peer) || near.has(p.peer)),
        verified: p.verified,
        peer: p,
      });
    }
    return out.sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name));
  }

  $: known = new Set(peers.map((p) => p.peer).filter(Boolean) as string[]);
  $: newNearby = nearby.filter((r) => !known.has(r.peer) && r.peer !== status?.peer_id && !linkedBy(r.peer, $modules));
  $: nearbyPeople = newNearby.map<Person>((r) => ({
    key: `near:${r.peer}`,
    kind: 'nearby',
    name: r.name || 'Unnamed device',
    online: true,
    verified: false,
    record: r,
  }));
  /** What each module has under its own name. */
  $: sections = $modules
    .map(({ id, name, built_in, view }) => ({
      id,
      name,
      people: fromModules.filter((p) => p.module?.of.id === id && !p.module.contact),
      actions: view.actions.filter((a) => !a.settings),
      notes: [view.problem, view.note].filter((n): n is string => !!n),
      built_in,
    }))
    // One that came with FileShare only shows when it's of use.
    .filter((s) => s.people.length + s.actions.length > 0 || (!s.built_in && s.notes.length > 0));

  function about(p: Person): string {
    if (p.module) {
      const via = p.module.peers.length > 0 ? `FileShare over ${p.module.of.name}` : p.module.of.name;
      const detail = p.module.detail;
      return p.module.contact ? [detail, via].filter(Boolean).join(' · ') : detail;
    }
    if (p.kind === 'nearby') return 'Runs FileShare';
    return `${p.online ? 'Online' : 'Device'}${p.verified ? ' · verified' : ''}`;
  }
  $: everyone = [...people, ...nearbyPeople, ...sections.flatMap((s) => s.people)];

  // ---- transfers ----------------------------------------------------------

  $: live = transfers.filter((t) => t.status === 'AwaitingDecision' || t.status === 'Active' || t.status === 'Offered');
  $: recent = transfers
    .filter((t) => !live.includes(t))
    .sort((a, b) => b.created_at - a.created_at)
    .slice(0, 8);
  // Whom a module no longer has can't be shown.
  $: if (sheet?.kind === 'contact') {
    const { key } = sheet.person;
    const now = everyone.find((p) => p.key === key);
    if (!now) sheet = null;
    else if (now !== sheet.person) sheet = { kind: 'contact', person: now };
  }
  $: offerOpen = sheet?.kind === 'offer' ? transfers.find((t) => t.id === (sheet as { id: string }).id) : undefined;

  function upsert(t: TransferSummary) {
    const i = transfers.findIndex((x) => x.id === t.id);
    transfers = i === -1 ? [t, ...transfers] : transfers.map((x, j) => (j === i ? t : x));
    sample(t.id, t.bytes_done);
  }

  function sample(id: string, bytes: number) {
    const now = Date.now();
    const prev = speeds[id];
    if (!prev) {
      speeds = { ...speeds, [id]: { lastBytes: bytes, lastAtMs: now, bytesPerSec: 0 } };
      return;
    }
    const dt = (now - prev.lastAtMs) / 1000;
    if (dt < 0.4) return;
    const inst = Math.max(0, bytes - prev.lastBytes) / dt;
    const bps = prev.bytesPerSec === 0 ? inst : prev.bytesPerSec * 0.6 + inst * 0.4;
    speeds = { ...speeds, [id]: { lastBytes: bytes, lastAtMs: now, bytesPerSec: bps } };
  }

  function onEvent(ev: BackendEvent) {
    switch (ev.type) {
      case 'offer_received':
        upsert(ev.transfer);
        void loadPeers();
        break;
      case 'transfer_updated':
        upsert(ev.transfer);
        break;
      case 'transfer_removed':
        transfers = transfers.filter((t) => t.id !== ev.id);
        break;
      case 'progress':
        transfers = transfers.map((t) =>
          t.id === ev.id ? { ...t, bytes_done: ev.bytes_done, bytes_total: ev.bytes_total } : t
        );
        sample(ev.id, ev.bytes_done);
        break;
      case 'file_completed':
        void api.getTransfer(ev.id).then(upsert).catch(() => {});
        break;
      case 'session_up':
        online = new Set(online).add(ev.peer);
        // Someone new may have just been added (a code pairing on their side).
        if (!peers.some((p) => p.peer === ev.peer)) void loadPeers();
        break;
      case 'peer_updated':
        // They told us their name: refresh contacts and their transfers.
        void loadPeers();
        void api.listTransfers().then((v) => (transfers = v)).catch(() => {});
        break;
      case 'session_down': {
        const next = new Set(online);
        next.delete(ev.peer);
        online = next;
        break;
      }
      case 'warning':
        notify('info', ev.message);
        if (ev.peer) void loadPeers();
        break;
      case 'code_used':
        void loadPeers();
        break;
    }
  }

  function onConnection(state: ConnectionState) {
    if (state === 'back') {
      connection = null;
      // Anything may have changed while it was away.
      online = new Set();
      void loadAll();
    } else {
      connection = state;
    }
  }

  // ---- loading ------------------------------------------------------------

  async function loadPeers() {
    peers = await api.listPeers().catch(() => peers);
  }

  async function loadModules() {
    clearTimeout(moduleTimer);
    $modules = await api.moduleList().catch(() => $modules);
    // Follow what one is busy with.
    const busy = (all: ModuleAction[]) => all.some((a) => a.busy);
    if ($modules.some(({ view: v, helper }) => helper?.busy || busy(v.actions) || v.people.some((p) => busy(p.actions)))) {
      moduleTimer = setTimeout(loadModules, 1000);
    }
  }

  async function loadAll() {
    try {
      [status, peers, transfers] = await Promise.all([
        api.getStatus(),
        api.listPeers(),
        api.listTransfers(),
      ]);
    } catch (e) {
      notify('error', `FileShare is not running: ${String(e)}`);
    }
    nearby = await api.listNearbyPeers().catch(() => []);
    await loadModules();
  }

  // ---- actions ------------------------------------------------------------

  async function pickAndSend(to: Person | null, folder = false) {
    try {
      const paths = await pickFilesOrFolders(folder);
      if (paths && paths.length > 0) sheet = { kind: 'send', paths, to };
    } catch (e) {
      notify('error', `Could not open the file picker: ${String(e)}`);
    }
  }

  async function send(to: Person, paths: string[], message: string | null, fromId?: string | null, picked?: string[] | null) {
    try {
      if (to.module) {
        await api.sendFiles(to.module.to, paths, null, null, picked);
      } else if (to.kind === 'nearby' && to.record) {
        await api.addPeer(to.record.peer, to.record.addresses, to.record.name);
        await api.sendFiles(to.record.peer, paths, message, fromId, picked);
        await loadPeers();
      } else if (to.peer) {
        await api.sendFiles(to.peer.peer ?? to.peer.handle ?? '', paths, message, fromId, picked);
      }
      sheet = null;
      transfers = await api.listTransfers();
    } catch (e) {
      notify('error', `Could not send: ${String(e)}`);
    }
  }

  async function sendDropped(to: Person, paths: string[]) {
    const what = paths.length === 1 ? baseName(paths[0]) : `${paths.length} items`;
    notify('info', `Sending ${what} to ${to.name}`);
    await send(to, paths, null, null);
  }

  async function accept(t: TransferSummary, files: number[] | null = null, dest: string | null = null) {
    try {
      await api.acceptTransfer(t.id, files, dest);
      if (sheet?.kind === 'offer') sheet = null;
    } catch (e) {
      notify('error', `Could not accept: ${String(e)}`);
    }
  }

  async function decline(id: string) {
    try {
      await api.rejectTransfer(id);
      if (sheet?.kind === 'offer') sheet = null;
      transfers = await api.listTransfers();
    } catch (e) {
      notify('error', String(e));
    }
  }

  async function act(f: () => Promise<unknown>) {
    try {
      await f();
    } catch (e) {
      notify('error', String(e));
    }
  }

  async function removeTransfer(id: string) {
    await act(() => api.removeTransfer(id));
    transfers = transfers.filter((t) => t.id !== id);
  }

  async function clearRecent() {
    for (const t of recent) await api.removeTransfer(t.id).catch(() => {});
    transfers = transfers.filter((t) => !recent.includes(t));
  }

  /** Show an offer still waiting for an answer (from its notification). */
  async function openOffer(id: string) {
    transfers = await api.listTransfers().catch(() => transfers);
    if (transfers.some((t) => t.id === id)) sheet = { kind: 'offer', id };
  }

  async function handleLink(uri: string) {
    const offer = uri.match(/^fileshare:\/\/offer\/([^/?#]+)/)?.[1];
    if (offer) return openOffer(offer);
    try {
      await api.importQr(uri);
      await loadPeers();
      notify('success', 'Contact added.');
    } catch (e) {
      notify('error', `Could not open link: ${String(e)}`);
    }
  }

  function personAt(pos: { x: number; y: number }): string | null {
    const scale = window.devicePixelRatio || 1;
    for (const [x, y] of [
      [pos.x, pos.y],
      [pos.x / scale, pos.y / scale],
    ]) {
      const key = document.elementFromPoint(x, y)?.closest<HTMLElement>('[data-drop]')?.dataset.drop;
      if (key) return key;
    }
    return null;
  }

  /** Open the send sheet for files shared from another app or the OS. */
  async function openShared() {
    const batches = await api.takePendingShare().catch(() => []);
    if (batches.length === 0) return;
    const paths = batches.flatMap((b) => b.paths);
    const key = [...batches].reverse().find((b) => b.to)?.to ?? null;
    const to = key ? (everyone.find((x) => x.key === key || x.peer?.peer === key) ?? null) : null;
    if (sheet?.kind === 'offer') {
      // Answer the incoming offer first; the share opens when it closes.
      queuedShare = { paths: [...(queuedShare?.paths ?? []), ...paths], to: to ?? queuedShare?.to ?? null };
      return;
    }
    const prev = sheet?.kind === 'send' ? sheet : null;
    sheet = { kind: 'send', paths: [...(prev?.paths ?? []), ...paths], to: to ?? prev?.to ?? null };
  }

  let queuedShare: { paths: string[]; to: Person | null } | null = null;
  $: if (sheet === null && queuedShare) {
    sheet = { kind: 'send', paths: queuedShare.paths, to: queuedShare.to };
    queuedShare = null;
  }

  onMount(async () => {
    await loadAll();
    try {
      onboarding = !!status && shouldOnboard(localStorage, { contacts: people.length, transfers: transfers.length });
    } catch {
      onboarding = false;
    }
    for (const uri of await api.takePendingDeepLinks().catch(() => [])) await handleLink(uri);
    await openShared();

    unsubs.push(await listenBackendEvents(onEvent));
    unsubs.push(await listenConnection(onConnection));
    unsubs.push(await listenDeepLinks((uri) => void handleLink(uri)));
    unsubs.push(await listenShared(() => void openShared()));
    unsubs.push(await listenTraySend(() => void pickAndSend(null)));
    unsubs.push(await listenOpenOffer((id) => void openOffer(id)));
    unsubs.push(
      await listenDragDrop((p) => {
        if (p.type === 'leave') {
          dragging = false;
          dragOver = null;
        } else if (p.type === 'drop') {
          const to = everyone.find((x) => x.key === personAt(p.position)) ?? null;
          dragging = false;
          dragOver = null;
          if (p.paths.length === 0) return;
          // On a person: send right away. Anywhere else: choose who.
          if (to) void sendDropped(to, p.paths);
          else sheet = { kind: 'send', paths: p.paths, to: null };
        } else {
          dragging = true;
          dragOver = personAt(p.position);
        }
      })
    );

    // Every 2 s: who is nearby, and the modules while their settings show.
    // Every 8 s: the modules otherwise.
    let ticks = 0;
    timer = setInterval(async () => {
      ticks += 1;
      nearby = await api.listNearbyPeers().catch(() => nearby);
      if (sheet?.kind === 'settings' || ticks % 4 === 0) await loadModules();
    }, 2000);
  });

  onDestroy(() => {
    clearTimeout(moduleTimer);
    unsubs.forEach((u) => u());
    if (timer) clearInterval(timer);
  });
</script>

{#snippet row(p: Person)}
  <div class="person" class:over={dragOver === p.key} data-drop={p.key}>
    <button type="button" class="cell tap" onclick={() => pickAndSend(p)}>
      <Avatar name={p.name} seed={p.key} size={42} online={p.online} />
      <span class="cell-main">
        <span class="cell-title">{p.name}</span>
        <span class="cell-sub">{about(p)}</span>
      </span>
    </button>
    {#if p.kind === 'device' || p.module?.contact || p.module?.actions.length}
      <button
        type="button"
        class="icon-btn"
        aria-label="About {p.name}"
        onclick={() => (sheet = { kind: 'contact', person: p })}
      >
        <Icon name="more" />
      </button>
    {/if}
  </div>
{/snippet}

<div class="app" class:dragging>
  <header class="top">
    <h1>FileShare</h1>
    <button type="button" class="icon-btn" aria-label="Add someone" onclick={() => (sheet = { kind: 'add' })}>
      <Icon name="plus" size={22} />
    </button>
    {#if !isWeb}
      <button type="button" class="icon-btn" aria-label="Activity" title="Network and disk activity" onclick={() => (sheet = { kind: 'activity' })}>
        <Icon name="activity" size={21} />
      </button>
    {/if}
    <button type="button" class="icon-btn" aria-label="Settings" onclick={() => (sheet = { kind: 'settings' })}>
      <Icon name="gear" size={21} />
    </button>
  </header>

  {#if connection}
    <div class="conn" role="status">
      {#if connection === 'lost'}
        <span>Lost the connection to FileShare's background service. Reconnecting…</span>
      {:else}
        <span>FileShare's background service stopped and couldn't be started again.</span>
        <button type="button" class="btn" onclick={() => void api.restartApp()}>Restart FileShare</button>
      {/if}
    </div>
  {/if}

  <main>
    <div class="content">
      <section class="col-people">
        {#if live.length > 0}
          <div class="group transfers narrow-only">
            {#each live as t (t.id)}
              <TransferRow
                {t}
                speed={speeds[t.id]?.bytesPerSec ?? 0}
                onOpen={(x) => (sheet = { kind: 'offer', id: x.id })}
                onAccept={(x) => accept(x)}
                onDecline={(x) => decline(x.id)}
                onPause={(id) => act(() => api.pauseTransfer(id))}
                onResume={(id) => act(() => api.resumeTransfer(id))}
                onCancel={(id) => act(() => api.cancelTransfer(id))}
                onRetry={(id) => act(() => api.retryTransfer(id))}
                onRemove={removeTransfer}
              />
            {/each}
          </div>
        {/if}

        {#if people.length === 0 && nearbyPeople.length === 0}
          <div class="empty">
            <div class="empty-icon"><Icon name="send" size={30} /></div>
            <h2>Send files to anyone</h2>
            <p class="muted">Add a person or one of your devices. They stay in this list.</p>
            <button type="button" class="btn primary" onclick={() => (sheet = { kind: 'add' })}>
              <Icon name="plus" size={18} /> Add someone
            </button>
          </div>
        {:else}
          {#if people.length > 0}
            <div class="group">{#each people as p (p.key)}{@render row(p)}{/each}</div>
          {/if}
          {#if nearbyPeople.length > 0}
            <h3 class="group-title">Nearby</h3>
            <div class="group">{#each nearbyPeople as p (p.key)}{@render row(p)}{/each}</div>
          {/if}
        {/if}

        {#each sections as s (s.id)}
          <h3 class="group-title">{s.name}</h3>
          <div class="group module">
            {#each s.people as p (p.key)}{@render row(p)}{/each}
            {#each s.notes as line}<p class="muted">{line}</p>{/each}
            <ModuleActions module={s.id} actions={s.actions} onChanged={loadModules} onNotify={notify} />
          </div>
        {/each}
      </section>

      <section class="col-activity">
        {#if live.length > 0}
          <div class="group transfers wide-only">
            {#each live as t (t.id)}
              <TransferRow
                {t}
                speed={speeds[t.id]?.bytesPerSec ?? 0}
                onOpen={(x) => (sheet = { kind: 'offer', id: x.id })}
                onAccept={(x) => accept(x)}
                onDecline={(x) => decline(x.id)}
                onPause={(id) => act(() => api.pauseTransfer(id))}
                onResume={(id) => act(() => api.resumeTransfer(id))}
                onCancel={(id) => act(() => api.cancelTransfer(id))}
                onRetry={(id) => act(() => api.retryTransfer(id))}
                onRemove={removeTransfer}
              />
            {/each}
          </div>
        {/if}
        {#if recent.length > 0}
          <div class="recent-head">
            <h3 class="group-title">Recent</h3>
            <button type="button" class="btn plain" onclick={clearRecent}>Clear</button>
          </div>
          <div class="group transfers">
            {#each recent as t (t.id)}
              <TransferRow
                {t}
                onOpen={(x) => (sheet = { kind: 'offer', id: x.id })}
                onAccept={(x) => accept(x)}
                onDecline={(x) => decline(x.id)}
                onPause={(id) => act(() => api.pauseTransfer(id))}
                onResume={(id) => act(() => api.resumeTransfer(id))}
                onCancel={(id) => act(() => api.cancelTransfer(id))}
                onRetry={(id) => act(() => api.retryTransfer(id))}
                onRemove={removeTransfer}
              />
            {/each}
          </div>
        {:else if live.length === 0 && everyone.length > 0}
          <p class="hint muted wide-only">
            <Icon name="inbox" /> Files people send you show up here.
          </p>
        {/if}
      </section>
    </div>
  </main>

  {#if everyone.length > 0}
    <div class="send-bar">
      <button type="button" class="btn primary" onclick={() => pickAndSend(null)}>
        <Icon name="send" size={18} /> Send files
      </button>
      {#if canPickFolder}
        <button type="button" class="btn folder" aria-label="Send a folder" title="Send a folder" onclick={() => pickAndSend(null, true)}>
          <Icon name="folder" size={18} />
        </button>
      {/if}
    </div>
  {/if}
</div>

{#if sheet?.kind === 'send'}
  <SendSheet
    paths={sheet.paths}
    recipient={sheet.to}
    people={everyone}
    onSend={send}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'add'}
  <AddSheet
    {nearby}
    contacts={peers.flatMap((p) => (p.peer ? [p.peer] : []))}
    self={status?.peer_id ?? null}
    onAdded={loadPeers}
    start={sheet.start ?? 'menu'}
    onNotify={notify}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'settings'}
  <SettingsSheet
    {status}
    onModulesChanged={loadModules}
    onStatusChanged={async () => {
      status = await api.getStatus().catch(() => status);
    }}
    onOpenRelays={() => (sheet = { kind: 'relays' })}
    onRunSetup={() => {
      sheet = null;
      onboarding = true;
    }}
    onNotify={notify}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'relays'}
  <RelaysSheet onNotify={notify} onClose={() => (sheet = null)} />
{:else if sheet?.kind === 'activity'}
  <ActivitySheet onClose={() => (sheet = null)} />
{:else if sheet?.kind === 'contact'}
  <ContactSheet
    person={sheet.person}
    onChanged={async () => {
      await loadPeers();
      await loadModules();
    }}
    onSend={(p) => {
      sheet = null;
      void pickAndSend(p);
    }}
    onNotify={notify}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'offer' && offerOpen}
  <OfferSheet
    offer={offerOpen}
    speed={speeds[offerOpen.id]?.bytesPerSec ?? 0}
    defaultDownloadDir={status?.download_dir ?? ''}
    onAccept={(id, files, dest) => accept(offerOpen!, files, dest)}
    onReject={decline}
    onVerifyPeer={async (peer) => {
      await act(() => api.updatePeer({ peer, verified: true }));
      await loadPeers();
      transfers = await api.listTransfers().catch(() => transfers);
    }}
    onClose={() => (sheet = null)}
  />
{/if}

{#if dragging}
  <div class="drop-hint" role="status">
    {#if dragOver}
      Drop to send to {everyone.find((x) => x.key === dragOver)?.name ?? 'them'}
    {:else if everyone.length > 0}
      Drop on someone to send right away, or anywhere to choose
    {:else}
      Drop to choose who to send to
    {/if}
  </div>
{/if}

{#if onboarding}
  <Onboarding
    {status}
    onStatusChanged={async () => {
      status = await api.getStatus().catch(() => status);
    }}
    onNotify={notify}
    onFinish={finishOnboarding}
  />
{/if}

<ToastStack {toasts} onDismiss={(id) => (toasts = toasts.filter((t) => t.id !== id))} />

<style>
  .app {
    height: 100%;
    display: flex;
    flex-direction: column;
    padding-left: var(--safe-left);
    padding-right: var(--safe-right);
  }

  .top {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: calc(var(--safe-top) + 8px) 12px 6px 20px;
  }

  .top h1 {
    flex: 1;
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }

  .top .icon-btn {
    width: 40px;
    height: 40px;
    color: var(--accent);
  }

  main {
    flex: 1;
    overflow-y: auto;
    -webkit-overflow-scrolling: touch;
  }

  .content {
    max-width: 640px;
    margin: 0 auto;
    padding: 8px 16px calc(96px + var(--safe-bottom));
  }

  .transfers {
    margin-bottom: 16px;
  }

  .person {
    display: flex;
    align-items: center;
    padding-right: 8px;
    transition: background 0.12s;
  }

  .person + .person {
    border-top: 1px solid var(--line);
  }

  .person .tap {
    flex: 1;
    min-width: 0;
    border-top: none;
  }

  .person.over {
    background: var(--accent-soft);
    box-shadow: inset 0 0 0 2px var(--accent);
  }

  .dragging .person {
    outline: 1px dashed transparent;
  }

  .drop-hint {
    position: fixed;
    left: 50%;
    bottom: 24px;
    transform: translateX(-50%);
    padding: 10px 16px;
    border-radius: 999px;
    background: var(--accent);
    color: #fff;
    font-weight: 600;
    box-shadow: 0 6px 24px rgb(0 0 0 / 0.2);
    pointer-events: none;
    z-index: 50;
    white-space: nowrap;
  }

  .recent-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
  }

  .empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 8px;
    padding: 12vh 24px 24px;
  }

  .empty-icon {
    width: 64px;
    height: 64px;
    border-radius: 999px;
    display: grid;
    place-items: center;
    background: var(--accent-soft);
    color: var(--accent);
    margin-bottom: 8px;
  }

  .empty h2 {
    font-size: 20px;
  }

  .empty .btn {
    margin-top: 12px;
  }

  .module p {
    margin: 12px 16px;
    font-size: 14px;
  }

  .hint {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 16px;
    font-size: 14px;
  }

  .send-bar {
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    display: flex;
    justify-content: center;
    padding: 12px 16px calc(12px + var(--safe-bottom));
    pointer-events: none;
    background: linear-gradient(to top, var(--bg) 55%, transparent);
  }

  .send-bar {
    gap: 8px;
  }

  .send-bar .btn {
    pointer-events: auto;
    min-height: 50px;
    min-width: 200px;
    font-size: 16px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.18);
  }

  .send-bar .btn.folder {
    min-width: 50px;
    padding: 0 14px;
    background: var(--surface);
    color: var(--accent);
  }

  .conn {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    margin: 0 16px 8px;
    padding: 10px 14px;
    border-radius: 12px;
    background: var(--danger-soft);
    font-size: 14px;
  }

  .conn span {
    flex: 1;
    min-width: 200px;
  }

  .wide-only {
    display: none;
  }

  /* Wide windows and landscape tablets: people left, transfers right. */
  @media (min-width: 900px) {
    .content {
      max-width: 1080px;
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
      gap: 24px;
      align-items: start;
    }

    .narrow-only {
      display: none;
    }

    .wide-only {
      display: block;
    }

    p.wide-only {
      display: flex;
    }

    .send-bar {
      justify-content: flex-end;
      background: none;
      padding-right: calc(24px + var(--safe-right));
    }
  }

  /* Phones on their side: little height, so keep the header and button small. */
  @media (max-height: 500px) {
    .top {
      padding-top: 6px;
    }

    .top h1 {
      font-size: 20px;
    }

    .send-bar {
      justify-content: flex-end;
      background: none;
      padding: 8px calc(16px + var(--safe-right)) calc(8px + var(--safe-bottom));
    }

    .send-bar .btn {
      min-height: 44px;
      min-width: 0;
    }

    .content {
      padding-bottom: calc(72px + var(--safe-bottom));
    }
  }
</style>
