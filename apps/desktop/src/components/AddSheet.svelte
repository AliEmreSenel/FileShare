<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import QrScanner from './QrScanner.svelte';
  import { api, isWeb, listenBackendEvents } from '../lib/api';
  import type { Scanned } from '../lib/qr';
  import type { BackendEvent, BlipPerson, BlipStatus, CodeWithQr, PeerRecord } from '../lib/types';

  export let blip: BlipStatus | null;
  export let nearby: PeerRecord[];
  export let contacts: string[] = [];
  export let self: string | null = null;
  $: others = nearby.filter((r) => r.peer !== self);
  export let onAdded: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onOpenSettings: () => void;
  export let onClose: () => void;
  /** The page to open on. */
  export let start: 'menu' | 'mycode' | 'enter' | 'nearby' = 'menu';

  let view: 'menu' | 'mycode' | 'enter' | 'scan' | 'nearby' | 'blip' = start === 'mycode' ? 'menu' : start;
  onMount(() => {
    if (start === 'mycode') void showCode();
  });

  // Nearby devices: refresh while the list is open.
  let nearbyTimer: ReturnType<typeof setInterval> | null = null;
  let added = new Set<string>();
  $: known = new Set([...contacts, ...added]);
  async function refreshNearby() {
    nearby = await api.listNearbyPeers().catch(() => nearby);
  }
  $: if (view === 'nearby' && !nearbyTimer) {
    void refreshNearby();
    nearbyTimer = setInterval(refreshNearby, 2000);
  } else if (view !== 'nearby' && nearbyTimer) {
    clearInterval(nearbyTimer);
    nearbyTimer = null;
  }

  // Scanned a QR code: pair by its code, or add the contact card.
  async function onScanned(s: Scanned) {
    busy = true;
    try {
      // A link with address hints pairs through them; a bare code through
      // the rendezvous server.
      if (s.kind === 'code' && (!s.uri || isWeb)) await api.pairCode(s.code);
      else await api.importQr(s.uri!);
      onNotify('success', 'Contact added.');
      await onAdded();
      onClose();
    } catch (err) {
      onNotify('error', `Could not add: ${String(err)}`);
      view = 'menu';
    } finally {
      busy = false;
    }
  }

  // Show my code
  let code: CodeWithQr | null = null;
  let codeErr = '';
  async function showCode() {
    view = 'mycode';
    codeErr = '';
    dropCode();
    try {
      code = await api.createCode(600);
    } catch (e) {
      codeErr = String(e);
    }
  }

  /** Withdraw the code shown, unless someone used it: nobody else may. */
  function dropCode() {
    if (code) void api.revokeCode(code.code).catch(() => {});
    code = null;
  }
  $: if (view !== 'mycode' && code) dropCode();

  const nameplateOf = (c: CodeWithQr | null) => c?.code.split('-')[0];
  async function onCodeEvent(ev: BackendEvent) {
    if (ev.type === 'code_used' && ev.nameplate === nameplateOf(code)) {
      code = null;
      onNotify('success', 'Contact added.');
      await onAdded();
      onClose();
    } else if (ev.type === 'code_burned' && ev.nameplate === nameplateOf(code)) {
      code = null;
      codeErr = 'Too many wrong tries: this code no longer works. Make a new one.';
    }
  }
  let stopEvents: (() => void) | null = null;
  onMount(async () => {
    stopEvents = await listenBackendEvents((ev) => void onCodeEvent(ev));
  });

  // Enter a code or link
  let entry = '';
  let busy = false;
  async function submitEntry(e: SubmitEvent) {
    e.preventDefault();
    const raw = entry.trim();
    if (!raw) return;
    busy = true;
    try {
      if (raw.startsWith('fileshare://')) await api.importQr(raw);
      else await api.pairCode(raw);
      onNotify('success', 'Contact added.');
      await onAdded();
      onClose();
    } catch (err) {
      onNotify('error', `Could not add: ${String(err)}`);
    } finally {
      busy = false;
    }
  }

  // Blip search
  let query = '';
  let results: BlipPerson[] = [];
  let searching = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  function onQuery() {
    if (timer) clearTimeout(timer);
    timer = setTimeout(async () => {
      if (query.trim().length < 2) {
        results = [];
        return;
      }
      searching = true;
      try {
        results = await api.blipSearch(query);
      } catch (e) {
        onNotify('error', String(e));
      } finally {
        searching = false;
      }
    }, 350);
  }
  onDestroy(() => {
    if (timer) clearTimeout(timer);
    if (nearbyTimer) clearInterval(nearbyTimer);
    stopEvents?.();
    dropCode();
  });

  async function addBlip(p: BlipPerson) {
    try {
      await api.blipSaveContact(p.user_id, p.name);
      results = results.map((r) => (r.user_id === p.user_id ? { ...r, saved: true } : r));
      await onAdded();
      onNotify('success', `${p.name} added.`);
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function addNearby(r: PeerRecord) {
    try {
      await api.addPeer(r.peer, r.addresses, r.name);
      added = new Set(added).add(r.peer);
      await onAdded();
      onNotify('success', `${r.name || 'Device'} added.`);
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  $: blipReady = !!blip?.available && blip.logged_in;
  $: title = {
    menu: 'Add someone',
    mycode: 'Your code',
    enter: 'Enter a code',
    scan: 'Scan their code',
    nearby: 'Nearby devices',
    blip: 'Find on Blip',
  }[view];
</script>

<Sheet {title} {onClose} onBack={view === 'menu' ? null : () => (view = 'menu')}>
  {#if view === 'menu'}
    <div class="group">
      <button type="button" class="cell" onclick={showCode}>
        <Icon name="qr" />
        <span class="cell-main">
          <span class="cell-title">Show my code</span>
          <span class="cell-sub">They type it, or scan it, on their device</span>
        </span>
        <Icon name="chevron" size={18} />
      </button>
      <button type="button" class="cell" onclick={() => (view = 'scan')}>
        <Icon name="camera" />
        <span class="cell-main">
          <span class="cell-title">Scan their code</span>
          <span class="cell-sub">Use the camera on the QR code they show you</span>
        </span>
        <Icon name="chevron" size={18} />
      </button>
      <button type="button" class="cell" onclick={() => (view = 'enter')}>
        <Icon name="plus" />
        <span class="cell-main">
          <span class="cell-title">Enter their code</span>
          <span class="cell-sub">Or paste a fileshare:// link</span>
        </span>
        <Icon name="chevron" size={18} />
      </button>
      {#if blip?.available}
        <button
          type="button"
          class="cell"
          onclick={() => (blipReady ? (view = 'blip') : onOpenSettings())}
        >
          <Icon name="search" />
          <span class="cell-main">
            <span class="cell-title">Find on Blip</span>
            <span class="cell-sub">
              {blipReady ? 'Search by name or email' : 'Sign in to your Blip account first'}
            </span>
          </span>
          <Icon name="chevron" size={18} />
        </button>
      {/if}
    </div>

    <div class="group nearby-entry">
      <button type="button" class="cell" onclick={() => (view = 'nearby')}>
        <Icon name="wifi" />
        <span class="cell-main">
          <span class="cell-title">Nearby devices</span>
          <span class="cell-sub">
            {others.length > 0
              ? `${others.length} on this network`
              : 'Devices with FileShare on this network'}
          </span>
        </span>
        <Icon name="chevron" size={18} />
      </button>
    </div>
  {:else if view === 'mycode'}
    {#if code}
      <p class="lead">On their device, ask them to tap <b>+</b>, then <b>Enter their code</b>, and type:</p>
      <div class="code mono">{code.code}</div>
      {#if code.qr_svg}<div class="qr">{@html code.qr_svg}</div>{/if}
      <p class="hint">Works once, for 10 minutes. Keep this open until they're added.</p>
      <div class="row">
        <button type="button" class="btn" onclick={() => navigator.clipboard?.writeText(code!.code)}>Copy</button>
        <button type="button" class="btn" onclick={showCode}>New code</button>
      </div>
    {:else if codeErr}
      <p class="hint error">{codeErr}</p>
      <div class="row">
        <button type="button" class="btn" onclick={showCode}>New code</button>
      </div>
    {:else}
      <p class="hint">Making a code…</p>
    {/if}
  {:else if view === 'scan'}
    {#if busy}
      <p class="hint">Adding…</p>
    {:else}
      <QrScanner onResult={onScanned} />
    {/if}
  {:else if view === 'nearby'}
    {#if others.length === 0}
      <p class="hint">Looking for devices with FileShare open on this network…</p>
    {:else}
      <div class="group">
        {#each others as r (r.peer)}
          <div class="cell">
            <Avatar name={r.name || 'Device'} seed={r.peer} size={36} online />
            <span class="cell-main"><span class="cell-title">{r.name || 'Unnamed device'}</span></span>
            {#if known.has(r.peer)}
              <span class="muted added"><Icon name="check" size={16} /> Contact</span>
            {:else}
              <button type="button" class="btn" onclick={() => addNearby(r)}>Add</button>
            {/if}
          </div>
        {/each}
      </div>
      <p class="hint">Added devices stay in your contacts, wherever they are later.</p>
    {/if}
  {:else if view === 'enter'}
    <form onsubmit={submitEntry}>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        class="input big"
        placeholder="e.g. 7-guitar-castle"
        autocapitalize="off"
        autocorrect="off"
        spellcheck="false"
        autofocus
        bind:value={entry}
      />
      <button type="submit" class="btn primary block" disabled={busy || !entry.trim()}>
        {busy ? 'Adding…' : 'Add'}
      </button>
    </form>
  {:else if view === 'blip'}
    <!-- svelte-ignore a11y_autofocus -->
    <input
      class="input"
      type="search"
      placeholder="Name or email"
      autocapitalize="off"
      autofocus
      bind:value={query}
      oninput={onQuery}
    />
    {#if results.length > 0}
      <div class="group results">
        {#each results as p (p.user_id)}
          <div class="cell">
            <Avatar name={p.name} seed={p.user_id} size={36} online={p.online} />
            <span class="cell-main">
              <span class="cell-title">{p.name}</span>
              <span class="cell-sub">{p.devices.join(', ')}</span>
            </span>
            {#if p.saved}
              <span class="muted added"><Icon name="check" size={16} /> Added</span>
            {:else}
              <button type="button" class="btn" onclick={() => addBlip(p)}>Add</button>
            {/if}
          </div>
        {/each}
      </div>
    {:else if searching}
      <p class="hint">Searching…</p>
    {:else if query.trim().length >= 2}
      <p class="hint">Nobody found.</p>
    {/if}
  {/if}
</Sheet>

<style>
  .lead {
    text-align: center;
    color: var(--text-2);
    margin: 8px 0 12px;
  }

  .code {
    text-align: center;
    font-size: 30px;
    font-weight: 700;
    letter-spacing: 0.02em;
    padding: 14px;
    border-radius: var(--radius);
    background: var(--surface);
    user-select: text;
    -webkit-user-select: text;
  }

  .qr {
    width: 188px;
    margin: 16px auto 0;
    padding: 10px;
    border-radius: 12px;
    background: #fff;
  }

  .qr :global(svg) {
    display: block;
    width: 100%;
    height: auto;
  }

  .hint {
    text-align: center;
    font-size: 13px;
    color: var(--text-3);
    margin: 12px 0;
  }

  .hint.error {
    color: var(--danger);
  }

  .row {
    display: flex;
    justify-content: center;
    gap: 10px;
  }

  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding-top: 8px;
  }

  .big {
    font-size: 20px;
    text-align: center;
    min-height: 52px;
  }

  .results {
    margin-top: 12px;
  }

  .nearby-entry {
    margin-top: 12px;
  }

  .added {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 14px;
  }
</style>
