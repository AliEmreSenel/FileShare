<script lang="ts">
  import { onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import { api } from '../lib/api';
  import type { RelayInfo, RelayPassInfo } from '../lib/types';

  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onBack: () => void;
  export let onClose: () => void;

  let relays: RelayInfo[] = [];
  let passes: RelayPassInfo[] = [];
  let addSpec = '';
  let passInput = '';

  let issueCommon = false;
  let issueSubject = '';
  let issueDays = 30;
  let issuedToken: string | null = null;

  let loading = true;
  let discovering = false;
  let busy = false;

  async function refresh() {
    loading = true;
    try {
      const [list, st] = await Promise.all([api.relayList(), api.relayStatus()]);
      relays = list.relays ?? [];
      passes = st.passes ?? [];
    } catch (e) {
      onNotify('error', `Could not load relays: ${String(e)}`);
    } finally {
      loading = false;
    }
  }

  onMount(refresh);

  async function discover() {
    discovering = true;
    try {
      const res = await api.relayDiscover();
      await refresh();
      const found = res.discovered?.length ?? 0;
      onNotify('info', found ? `Found ${found} ${found === 1 ? 'relay' : 'relays'}.` : 'Found no other relays.');
    } catch (e) {
      onNotify('error', String(e));
    } finally {
      discovering = false;
    }
  }

  async function addRelay(e: SubmitEvent) {
    e.preventDefault();
    const spec = addSpec.trim();
    if (!spec) return;
    busy = true;
    try {
      await api.relayAdd(spec);
      addSpec = '';
      await refresh();
      onNotify('success', 'Relay added.');
    } catch (err) {
      onNotify('error', String(err));
    } finally {
      busy = false;
    }
  }

  async function removeRelay(url: string) {
    try {
      await api.relayRemove(url);
      await refresh();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function addPass(e: SubmitEvent) {
    e.preventDefault();
    const raw = passInput.trim();
    if (!raw) return;
    busy = true;
    try {
      await api.relayPassAdd(raw);
      passInput = '';
      await refresh();
      onNotify('success', 'Relay pass added.');
    } catch (err) {
      onNotify('error', String(err));
    } finally {
      busy = false;
    }
  }

  async function removePass(pass: RelayPassInfo) {
    try {
      await api.relayPassRemove(pass);
      await refresh();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function issuePass(e: SubmitEvent) {
    e.preventDefault();
    if (!issueCommon && !issueSubject.trim()) {
      onNotify('error', 'Enter a recipient Peer ID or choose "For anyone who has it".');
      return;
    }
    busy = true;
    try {
      const res = await api.relayPassIssue({
        subject: issueCommon ? null : issueSubject.trim(),
        common: issueCommon,
        days: Number(issueDays) || 30,
      });
      issuedToken = res.pass;
      await navigator.clipboard?.writeText(res.pass).catch(() => {});
      onNotify('success', 'Pass issued (copied if clipboard is available).');
    } catch (err) {
      onNotify('error', String(err));
    } finally {
      busy = false;
    }
  }
</script>

<Sheet title="Relays & Passes" {onBack} {onClose}>
  <div class="toolbar">
    <span class="muted">{relays.length} relay{relays.length === 1 ? '' : 's'}</span>
    <button type="button" class="btn" disabled={discovering} onclick={discover}>
      {discovering ? 'Discovering…' : 'Discover relays'}
    </button>
  </div>

  <div class="group">
    {#if loading && relays.length === 0}
      <div class="cell"><span class="muted">Loading…</span></div>
    {:else if relays.length === 0}
      <div class="cell"><span class="muted">No relays configured or discovered yet.</span></div>
    {:else}
      {#each relays as r (r.url)}
        <div class="cell">
          <span class="cell-main">
            <span class="cell-title mono url">{r.url}</span>
            <span class="cell-sub badges">
              <span class="badge" class:ok={r.connected && !r.quarantined} class:warn={r.quarantined}>
                {r.quarantined ? 'quarantined' : r.connected ? 'connected' : 'idle'}
              </span>
              {#if r.ewma_rtt_ms != null}
                <span class="badge">{r.ewma_rtt_ms} ms</span>
              {/if}
              <span class="badge">{r.access}</span>
              <span class="badge">{r.source}</span>
            </span>
          </span>
          {#if r.configured && r.source === 'use_relays'}
            <button type="button" class="btn plain" onclick={() => removeRelay(r.url)}>Remove</button>
          {/if}
        </div>
      {/each}
    {/if}
  </div>

  <h3 class="group-title">Add peer relay</h3>
  <form class="group cell form" onsubmit={addRelay}>
    <input
      class="input mono"
      placeholder="wss://host:port/v2/ws#<peer_id>"
      bind:value={addSpec}
    />
    <button type="submit" class="btn primary" disabled={busy || !addSpec.trim()}>Add</button>
  </form>

  <h3 class="group-title">Stored relay passes ({passes.length})</h3>
  <div class="group">
    {#if passes.length === 0}
      <div class="cell"><span class="muted">No stored passes.</span></div>
    {:else}
      {#each passes as p (p.index)}
        <div class="cell">
          <span class="cell-main">
            <span class="cell-title">
              #{p.index} · {p.issuer_fingerprint}
              {p.common ? ' · For anyone' : ''}
            </span>
            <span class="cell-sub">{p.expired ? 'Expired' : 'Active'}{p.label ? ` · ${p.label}` : ''}</span>
          </span>
          <button type="button" class="btn plain" onclick={() => removePass(p)}>Remove</button>
        </div>
      {/each}
    {/if}
    <form class="cell form" onsubmit={addPass}>
      <input class="input mono" placeholder="Paste a pass" bind:value={passInput} />
      <button type="submit" class="btn" disabled={busy || !passInput.trim()}>Add</button>
    </form>
  </div>

  <h3 class="group-title">Issue a relay pass</h3>
  <form class="group issue-box" onsubmit={issuePass}>
    <label class="cell">
      <span class="cell-main">
        <span class="cell-title">For anyone who has it</span>
      </span>
      <span class="switch">
        <input type="checkbox" bind:checked={issueCommon} />
        <span></span>
      </span>
    </label>
    {#if !issueCommon}
      <div class="cell">
        <input class="input mono" placeholder="Recipient Peer ID" bind:value={issueSubject} />
      </div>
    {/if}
    <div class="cell form">
      <span class="cell-title">Days it’s valid</span>
      <input class="input days" type="number" min="1" max="3650" bind:value={issueDays} aria-label="Days valid" />
      <button type="submit" class="btn primary" disabled={busy}>Issue</button>
    </div>
    {#if issuedToken}
      <div class="cell column">
        <textarea class="input mono token" rows="3" readonly value={issuedToken}></textarea>
        <button
          type="button"
          class="btn plain"
          onclick={() => navigator.clipboard?.writeText(issuedToken ?? '')}
        >
          Copy token
        </button>
      </div>
    {/if}
  </form>
</Sheet>

<style>
  .toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 10px;
  }

  .url {
    font-size: 13px;
    word-break: break-all;
  }

  .badges {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin-top: 4px;
  }

  .badge {
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 999px;
    background: var(--surface-2);
    color: var(--text-2);
  }

  .badge.ok {
    color: var(--ok);
  }

  .badge.warn {
    color: var(--danger);
  }

  .form {
    gap: 8px;
  }

  .form .input {
    flex: 1;
  }

  .days {
    max-width: 84px;
  }

  .column {
    flex-direction: column;
    align-items: stretch;
    gap: 6px;
  }

  .token {
    padding: 8px 10px;
    font-size: 12px;
    resize: vertical;
  }
</style>
