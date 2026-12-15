<script lang="ts">
  import { onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import { api, isWeb } from '../lib/api';
  import { formatLimit, LIMIT_PRESETS, splitSasWords } from '../lib/format';
  import type { ExternalAccountInfo, IdentityInfo, Person, RateLimits } from '../lib/types';
  import { personVia } from '../lib/via';

  export let person: Person;
  export let onChanged: () => Promise<void>;
  export let onSend: (p: Person) => void;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onClose: () => void;

  let name = person.name;
  let words: string[] = [];
  let confirmRemove = false;
  let identities: IdentityInfo[] = [];
  let preferredIdentity = person.peer?.preferred_identity ?? '';
  let extAccounts: ExternalAccountInfo[] = [];
  let preferredAccount = '';

  $: peerId = person.peer?.peer ?? null;

  onMount(async () => {
    if (peerId && !person.verified) {
      words = splitSasWords(await api.peerSas(peerId).catch(() => ''));
    }
    if (!isWeb && peerId) {
      const idRes = await api.identitiesList().catch(() => null);
      identities = idRes?.identities ?? [];
    }
    if (!isWeb && person.kind === 'blip' && person.blip) {
      const extRes = await api.externalAccountsList().catch(() => null);
      extAccounts = extRes?.accounts ?? [];
      preferredAccount = extRes?.preferred_accounts?.[person.blip.user_id] ?? '';
    }
  });

  // The user's own device: its name is set on the device itself.
  $: own = !!person.blip?.own;

  async function saveName() {
    const n = name.trim();
    if (!n || n === person.name) return;
    try {
      if (person.kind === 'blip' && person.blip) await api.blipSaveContact(person.blip.user_id, n);
      else if (peerId) await api.updatePeer({ peer: peerId, name: n });
      await onChanged();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function setFlag(patch: {
    verified?: boolean;
    auto_accept?: boolean;
    preferred_identity?: string | null;
  }) {
    if (!peerId) return;
    try {
      await api.updatePeer({ peer: peerId, ...patch });
      await onChanged();
      if (patch.verified) person = { ...person, verified: true };
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  // Speed limits for everything exchanged with this device.
  let limits: RateLimits = { ...(person.peer?.limits ?? {}) };
  const choices = (cur?: number | null) => [...new Set([...LIMIT_PRESETS, ...(cur ? [cur] : [])])].sort((a, b) => a - b);
  async function setLimit(dir: 'upload' | 'download', v: string) {
    if (!peerId) return;
    limits = { ...limits, [dir]: v ? Number(v) : null };
    try {
      await api.updatePeer({ peer: peerId, limits });
      await onChanged();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function setPreferredExtAccount(accountId: string) {
    if (person.kind !== 'blip' || !person.blip) return;
    preferredAccount = accountId;
    try {
      await api.externalAccountsSetPreferred(person.blip.user_id, accountId || null);
      await onChanged();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function remove(block = false) {
    try {
      if (person.kind === 'blip' && person.blip) await api.blipForgetContact(person.blip.user_id);
      else if (peerId && block) await api.blockPeer(peerId, true);
      else if (peerId) await api.removePeer(peerId);
      await onChanged();
      if (block) onNotify('info', `Blocked ${person.name}. Unblock in Settings.`);
      onClose();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  $: detail =
    person.kind === 'blip'
      ? `${person.blip?.own ? 'Your device · ' : ''}${person.blip ? personVia(person.blip) : 'Blip'}${person.blip?.devices.length ? ` · ${person.blip.devices.join(', ')}` : ''}`
      : person.online
        ? 'Connected now'
        : 'FileShare device';
</script>

<Sheet title="" {onClose}>
  <div class="head">
    <Avatar name={name || person.name} seed={person.key} size={72} online={person.online} />
    <input
      class="name"
      aria-label="Name"
      readonly={own}
      bind:value={name}
      onblur={saveName}
      onkeydown={(e) => e.key === 'Enter' && (e.currentTarget as HTMLInputElement).blur()}
    />
    <p class="muted">{detail}</p>
    <button type="button" class="btn primary send" onclick={() => onSend(person)}>
      <Icon name="send" size={18} /> Send files
    </button>
  </div>

  {#if peerId}
    {#if !person.verified && words.length > 0}
      <h3 class="group-title">Safety check</h3>
      <div class="group sas">
        <p class="muted">Compare these words with the ones on their screen. If they match, nobody is in between.</p>
        <div class="words">{#each words as w}<span>{w}</span>{/each}</div>
        <button type="button" class="btn plain" onclick={() => setFlag({ verified: true })}>They match</button>
      </div>
    {:else if person.verified}
      <p class="verified"><Icon name="shield" size={16} /> Verified</p>
    {/if}

    <div class="group" style="margin-top:16px">
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">Accept files automatically</span>
          <span class="cell-sub">
            {person.verified
              ? `Skip the question when ${person.name} sends`
              : 'Only for verified devices: do the safety check first'}
          </span>
        </span>
        <span class="switch">
          <input
            type="checkbox"
            disabled={!person.verified}
            checked={person.verified && person.peer?.auto_accept}
            onchange={(e) => setFlag({ auto_accept: e.currentTarget.checked })}
          />
          <span></span>
        </span>
      </label>
      {#if identities.length > 1}
        <label class="cell">
          <span class="cell-main">
            <span class="cell-title">Send from identity</span>
            <span class="cell-sub">Used automatically when sending to {person.name}</span>
          </span>
          <select
            class="input"
            style="width:auto"
            value={preferredIdentity}
            onchange={(e) => {
              preferredIdentity = e.currentTarget.value;
              void setFlag({ preferred_identity: preferredIdentity || '' });
            }}
          >
            <option value="">Default identity</option>
            {#each identities as id (id.slug)}
              <option value={id.slug}>{id.label} ({id.fingerprint})</option>
            {/each}
          </select>
        </label>
      {/if}
    </div>

    {#if !isWeb}
      <h3 class="group-title">Speed limits for {person.name}</h3>
      <div class="group">
        {#each [['upload', 'Sending to them'], ['download', 'Receiving from them']] as [dir, label]}
          <label class="cell">
            <span class="cell-main"><span class="cell-title">{label}</span></span>
            <select
              class="input"
              style="width:auto"
              value={limits[dir as 'upload' | 'download'] ? String(limits[dir as 'upload' | 'download']) : ''}
              onchange={(e) => setLimit(dir as 'upload' | 'download', e.currentTarget.value)}
            >
              <option value="">No limit</option>
              {#each choices(limits[dir as 'upload' | 'download']) as l}<option value={String(l)}>{formatLimit(l)}</option>{/each}
            </select>
          </label>
        {/each}
      </div>
      <p class="muted small-note">App-wide and per-transfer limits apply too; the lowest one wins.</p>
    {/if}
  {:else if person.kind === 'blip' && !own && extAccounts.length > 1}
    <div class="group" style="margin-top:16px">
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">Send from account</span>
          <span class="cell-sub">Preferred account for {person.name}</span>
        </span>
        <select
          class="input"
          style="width:auto"
          value={preferredAccount}
          onchange={(e) => setPreferredExtAccount(e.currentTarget.value)}
        >
          <option value="">Default account</option>
          {#each extAccounts as acct (acct.id)}
            <option value={acct.id}>{acct.email || acct.user_id}</option>
          {/each}
        </select>
      </label>
    </div>
  {/if}

  {#if !own}
  <div class="group" style="margin-top:16px">
    {#if confirmRemove}
      <div class="cell confirm">
        <span class="cell-main">
          <span class="cell-title">Remove {person.name}?</span>
          {#if peerId && !isWeb}
            <span class="cell-sub">Removed, they can still reach you as a new device. Blocked, they can't connect or send.</span>
          {/if}
        </span>
        <button type="button" class="btn" onclick={() => (confirmRemove = false)}>Keep</button>
        {#if peerId && !isWeb}
          <button type="button" class="btn danger" onclick={() => remove(true)}>Block</button>
        {/if}
        <button type="button" class="btn danger" onclick={() => remove()}>Remove</button>
      </div>
    {:else}
      <button type="button" class="cell danger-text" onclick={() => (confirmRemove = true)}>
        Remove contact
      </button>
    {/if}
  </div>
  {/if}
</Sheet>

<style>
  .head {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    padding-bottom: 8px;
  }

  .name {
    margin-top: 8px;
    width: 100%;
    max-width: 320px;
    text-align: center;
    font-size: 22px;
    font-weight: 700;
    border: none;
    background: transparent;
    outline: none;
    border-radius: 8px;
    padding: 2px 6px;
  }

  .name:focus {
    background: var(--surface);
  }

  .send {
    margin-top: 10px;
    min-width: 180px;
  }

  .sas {
    padding: 12px 16px 6px;
  }

  .sas p {
    font-size: 14px;
  }

  .words {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 10px 0 4px;
  }

  .words span {
    padding: 4px 10px;
    border-radius: 8px;
    background: var(--surface-2);
    font-weight: 600;
  }

  .verified {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    color: var(--ok);
    font-weight: 600;
    margin-top: 6px;
  }

  .danger-text {
    color: var(--danger);
    justify-content: center;
    font-weight: 500;
  }

  .confirm {
    flex-wrap: wrap;
  }

  .confirm .btn {
    min-height: 34px;
  }
</style>
