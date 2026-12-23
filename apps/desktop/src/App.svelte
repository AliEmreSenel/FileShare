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
  import { linkedOf, linkedPeers, personVia, pluginNames } from './lib/via';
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
    BlipPerson,
    BlipStatus,
    BluetoothDevice,
    BluetoothStatus,
    ConnectionState,
    GuiStatus,
    PeerEntry,
    PeerRecord,
    Person,
    Plugin,
    PluginAction,
    SpeedSample,
    ToastItem,
    TransferSummary,
  } from './lib/types';

  let status: GuiStatus | null = null;
  let peers: PeerEntry[] = [];
  let nearby: PeerRecord[] = [];
  let blip: BlipStatus | null = null;
  let blipPeople: BlipPerson[] = [];
  let bt: BluetoothStatus | null = null;
  let btDevices: BluetoothDevice[] = [];
  let btScanning = false;
  let plugins: Plugin[] | null = null;
  let pluginTimer: ReturnType<typeof setTimeout> | undefined;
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

  $: people = buildPeople(peers, nearby, blipPeople, online);
  $: linkedPeers.set(linkedOf(blipPeople));

  function buildPeople(
    peers: PeerEntry[],
    nearby: PeerRecord[],
    blipPeople: BlipPerson[],
    online: Set<string>
  ): Person[] {
    const near = new Set(nearby.map((r) => r.peer));
    const out: Person[] = [];
    // A FileShare device met through Blip shows once, as its Blip person.
    const linked = linkedOf(blipPeople);
    for (const p of peers) {
      const key = p.peer ?? p.handle;
      if (!key || p.blocked || (p.peer && linked.has(p.peer))) continue;
      out.push({
        key: `dev:${key}`,
        kind: 'device',
        name: deviceName(p),
        online: !!p.peer && (online.has(p.peer) || near.has(p.peer)),
        verified: p.verified,
        peer: p,
      });
    }
    for (const b of blipPeople) {
      out.push({
        key: `blip:${b.send_to ?? b.user_id}`,
        kind: 'blip',
        name: b.name,
        online: b.online,
        verified: false,
        blip: b,
      });
    }
    return out.sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name));
  }

  $: known = new Set(peers.map((p) => p.peer).filter(Boolean) as string[]);
  $: newNearby = nearby.filter((r) => !known.has(r.peer) && r.peer !== status?.peer_id);
  $: nearbyPeople = newNearby.map<Person>((r) => ({
    key: `near:${r.peer}`,
    kind: 'nearby',
    name: r.name || 'Unnamed device',
    online: true,
    verified: false,
    record: r,
  }));
  // Bluetooth: devices that take files (paired ones, and any found by
  // looking), or on Android the system's own Bluetooth sharing. One that runs
  // FileShare is under Nearby, where files take the faster network; without
  // a network, Bluetooth is all there is.
  $: btShown = !!bt && (bt.system_share || (bt.files && !!bt.adapter));
  $: btPeople = [
    ...btDevices.filter((d) => !d.peer || !navigator.onLine).map<Person>((d) => ({
      key: `bt:${d.address}`,
      kind: 'bluetooth',
      name: d.name?.trim() || d.address,
      online: false,
      verified: false,
      bluetooth: d,
    })),
    ...(bt?.system_share
      ? [{ key: 'bt:system', kind: 'bluetooth', name: 'Send via Bluetooth', online: false, verified: false } as Person]
      : []),
  ];
  $: pluginPeople = (plugins ?? []).flatMap((p) =>
    p.view.people.map<Person>((d) => ({
      key: d.to,
      kind: 'plugin',
      name: d.name,
      online: false,
      verified: false,
      plugin: { ...d, plugin: p.name },
    })),
  );
  $: everyone = [...people, ...nearbyPeople, ...pluginPeople, ...btPeople];

  // ---- transfers ----------------------------------------------------------

  $: live = transfers.filter((t) => t.status === 'AwaitingDecision' || t.status === 'Active' || t.status === 'Offered');
  $: recent = transfers
    .filter((t) => !live.includes(t))
    .sort((a, b) => b.created_at - a.created_at)
    .slice(0, 8);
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

  async function loadBlip() {
    blip = await api.blipStatus().catch(() => null);
    blipPeople = blip?.logged_in ? await api.blipPeople().catch(() => []) : [];
  }

  async function loadBluetooth() {
    if (isWeb || btScanning) return;
    bt = await api.bluetoothStatus().catch(() => null);
    btDevices = bt?.files && bt.adapter?.powered ? await api.bluetoothDevices().catch(() => btDevices) : [];
  }

  async function lookForBluetooth() {
    btScanning = true;
    try {
      btDevices = await api.bluetoothDevices(true);
      if (btDevices.length === 0) notify('info', 'No devices that take files over Bluetooth were found. Is the other one visible?');
    } catch (e) {
      notify('error', String(e));
    } finally {
      btScanning = false;
    }
  }

  async function loadPlugins() {
    clearTimeout(pluginTimer);
    // Fails where there can't be any (phones).
    plugins = isWeb ? null : await api.pluginList().catch(() => null);
    if (!plugins) return;
    pluginNames.set(Object.fromEntries(plugins.map((p) => [p.id, p.name])));
    // Follow what one is busy with.
    if (plugins.some((p) => p.view.actions.some((a) => a.busy))) pluginTimer = setTimeout(loadPlugins, 1000);
  }

  async function pluginAct(p: Plugin, a: PluginAction) {
    await act(() => api.pluginAct(p.id, a.id));
    await loadPlugins();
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
    await Promise.all([loadBlip(), loadBluetooth(), loadPlugins()]);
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

  async function send(to: Person, paths: string[], message: string | null, fromId?: string | null) {
    try {
      if (to.kind === 'blip' && to.blip) {
        // From the chosen account or not at all: falling back to another
        // account would send as someone the user didn't pick.
        if (fromId) await api.externalAccountsSend(to.blip.send_to ?? to.blip.user_id, paths, fromId);
        else await api.blipSend(to.blip.send_to ?? to.blip.user_id, paths);
      } else if (to.kind === 'bluetooth') {
        if (to.bluetooth) await api.sendFiles(`bluetooth://${to.bluetooth.address}`, paths, null, null);
        else await api.bluetoothShare(paths);
      } else if (to.plugin) {
        await api.sendFiles(to.plugin.to, paths, null, null);
      } else if (to.kind === 'nearby' && to.record) {
        await api.addPeer(to.record.peer, to.record.addresses, to.record.name);
        await api.sendFiles(to.record.peer, paths, message, fromId);
        await loadPeers();
      } else if (to.peer) {
        await api.sendFiles(to.peer.peer ?? to.peer.handle ?? '', paths, message, fromId);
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
      onboarding = !!status && shouldOnboard(localStorage, { contacts: peers.length + blipPeople.length, transfers: transfers.length });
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

    // Every 2 s: who is nearby, and Blip status while it is still
    // connecting. Every 8 s: the slower lists and the Blip status otherwise.
    let ticks = 0;
    timer = setInterval(async () => {
      ticks += 1;
      const connecting = !!blip?.logged_in && !blip.connected && blip.level !== 'off';
      if (connecting || ticks % 4 === 0) {
        if (blip?.available) blip = await api.blipStatus().catch(() => blip);
      }
      nearby = await api.listNearbyPeers().catch(() => nearby);
      if (ticks % 4 !== 0) return;
      if (blip?.logged_in) blipPeople = await api.blipPeople().catch(() => blipPeople);
      await Promise.all([loadBluetooth(), loadPlugins()]);
    }, 2000);
  });

  onDestroy(() => {
    clearTimeout(pluginTimer);
    unsubs.forEach((u) => u());
    if (timer) clearInterval(timer);
  });
</script>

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
            <div class="group">
              {#each people as p (p.key)}
                <div class="person" class:over={dragOver === p.key} data-drop={p.key}>
                  <button type="button" class="cell tap" onclick={() => pickAndSend(p)}>
                    <Avatar name={p.name} seed={p.key} size={42} online={p.online} />
                    <span class="cell-main">
                      <span class="cell-title">{p.name}</span>
                      <span class="cell-sub">
                        {p.kind === 'blip' && p.blip ? `${p.blip.own ? 'Your device · ' : ''}${personVia(p.blip)}` : p.online ? 'Online' : 'Device'}{p.verified ? ' · verified' : ''}
                      </span>
                    </span>
                  </button>
                  <button
                    type="button"
                    class="icon-btn"
                    aria-label="About {p.name}"
                    onclick={() => (sheet = { kind: 'contact', person: p })}
                  >
                    <Icon name="more" />
                  </button>
                </div>
              {/each}
            </div>
          {/if}

          {#if nearbyPeople.length > 0}
            <h3 class="group-title">Nearby</h3>
            <div class="group">
              {#each nearbyPeople as p (p.key)}
                <div class="person" class:over={dragOver === p.key} data-drop={p.key}>
                  <button type="button" class="cell tap" onclick={() => pickAndSend(p)}>
                    <Avatar name={p.name} seed={p.key} size={42} online />
                    <span class="cell-main">
                      <span class="cell-title">{p.name}</span>
                      <span class="cell-sub">Runs FileShare</span>
                    </span>
                  </button>
                </div>
              {/each}
            </div>
          {/if}
        {/if}
        {#if nearbyPeople.length === 0 && (bt?.discovering || bt?.discovery_problem)}
          <p class="nearby-note muted">
            {bt.discovering ? 'Looking for devices nearby that have FileShare open…' : bt.discovery_problem}
          </p>
        {/if}

        {#each plugins ?? [] as plugin (plugin.id)}
          <h3 class="group-title">{plugin.name}</h3>
          <div class="group plugin">
            {#each pluginPeople.filter((p) => plugin.view.people.some((d) => d.to === p.key)) as p (p.key)}
              <div class="person" class:over={dragOver === p.key} data-drop={p.key}>
                <button type="button" class="cell tap" onclick={() => pickAndSend(p)}>
                  <Avatar name={p.name} seed={p.key} size={42} />
                  <span class="cell-main">
                    <span class="cell-title">{p.name}</span>
                    <span class="cell-sub">{p.plugin?.detail}</span>
                  </span>
                </button>
              </div>
            {/each}
            {#each [plugin.view.problem, plugin.view.note].filter(Boolean) as line}
              <p class="muted">{line}</p>
            {/each}
            {#each plugin.view.actions.filter((a) => a.on === null) as a (a.id)}
              <button type="button" class="cell tap" disabled={a.busy} onclick={() => pluginAct(plugin, a)}>
                <span class="bt-icon"><Icon name="plug" size={20} /></span>
                <span class="cell-main">
                  <span class="cell-title">{a.title}</span>
                  <span class="cell-sub">{a.detail}</span>
                </span>
              </button>
            {/each}
          </div>
        {/each}

        {#if btShown}
          <h3 class="group-title">Bluetooth</h3>
          <div class="group">
            {#each btPeople as p (p.key)}
              <div class="person" class:over={dragOver === p.key} data-drop={p.key}>
                <button type="button" class="cell tap" onclick={() => pickAndSend(p)}>
                  <span class="bt-icon"><Icon name="bluetooth" size={22} /></span>
                  <span class="cell-main">
                    <span class="cell-title">{p.name}</span>
                    <span class="cell-sub">
                      {p.bluetooth
                        ? `${p.bluetooth.kind === 'phone' ? 'Phone' : p.bluetooth.kind === 'computer' ? 'Computer' : 'Device'}${p.bluetooth.paired ? ' · paired' : ''}`
                        : 'Pick a device nearby'}
                    </span>
                  </span>
                </button>
              </div>
            {/each}
            {#if bt?.files}
              <button type="button" class="cell tap" disabled={btScanning || !bt.adapter?.powered} onclick={lookForBluetooth}>
                <span class="bt-icon"><Icon name="search" size={20} /></span>
                <span class="cell-main">
                  <span class="cell-title">{btScanning ? 'Looking for devices…' : 'Look for devices'}</span>
                  <span class="cell-sub">
                    {bt.adapter?.powered ? 'Phones and computers nearby that take files over Bluetooth' : 'Bluetooth is off'}
                  </span>
                </span>
              </button>
            {/if}
          </div>
        {/if}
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
    {blip}
    {nearby}
    contacts={peers.flatMap((p) => (p.peer ? [p.peer] : []))}
    self={status?.peer_id ?? null}
    onAdded={async () => {
      await loadPeers();
      await loadBlip();
    }}
    start={sheet.start ?? 'menu'}
    onNotify={notify}
    onOpenSettings={() => (sheet = { kind: 'settings' })}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'settings'}
  <SettingsSheet
    {status}
    {blip}
    onBlipChanged={loadBlip}
    {plugins}
    onPluginsChanged={loadPlugins}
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
      await loadBlip();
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
    {blip}
    onStatusChanged={async () => {
      status = await api.getStatus().catch(() => status);
    }}
    onBlipChanged={loadBlip}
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

  .bt-icon {
    display: grid;
    place-items: center;
    width: 42px;
    height: 42px;
    flex: none;
    border-radius: 50%;
    background: var(--accent-soft);
    color: var(--accent);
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

  .plugin p {
    margin: 12px 16px;
    font-size: 14px;
  }

  .nearby-note {
    margin: 14px 16px 0;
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
