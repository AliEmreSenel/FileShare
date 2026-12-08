<script lang="ts">
  import { onDestroy } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import { api } from '../lib/api';
  import type { BlipPerson, BlipStatus, CodeWithQr, PeerRecord } from '../lib/types';

  export let blip: BlipStatus | null;
  export let nearby: PeerRecord[];
  export let onAdded: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onOpenSettings: () => void;
  export let onClose: () => void;

  let view: 'menu' | 'mycode' | 'enter' | 'blip' = 'menu';

  // Show my code
  let code: CodeWithQr | null = null;
  let codeErr = '';
  async function showCode() {
    view = 'mycode';
    codeErr = '';
    try {
      code = await api.createCode(600);
    } catch (e) {
      codeErr = String(e);
    }
  }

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
  onDestroy(() => timer && clearTimeout(timer));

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
      await onAdded();
      onNotify('success', `${r.name || 'Device'} added.`);
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  $: blipReady = !!blip?.available && blip.logged_in;
  $: title = { menu: 'Add someone', mycode: 'Your code', enter: 'Enter a code', blip: 'Find on Blip' }[view];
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

    {#if nearby.length > 0}
      <h3 class="group-title">Nearby</h3>
      <div class="group">
        {#each nearby as r (r.peer)}
          <div class="cell">
            <Avatar name={r.name || 'Device'} seed={r.peer} size={36} online />
            <span class="cell-main"><span class="cell-title">{r.name || 'Unnamed device'}</span></span>
            <button type="button" class="btn" onclick={() => addNearby(r)}>Add</button>
          </div>
        {/each}
      </div>
    {/if}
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
    {:else}
      <p class="hint">Making a code…</p>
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

  .added {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 14px;
  }
</style>
