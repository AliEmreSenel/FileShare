<script lang="ts">
  import { onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import { api, baseName, canPickFolder, isWeb, pickFilesOrFolders } from '../lib/api';
  import type { ExternalAccountInfo, IdentityInfo, Person } from '../lib/types';

  export let paths: string[];
  export let recipient: Person | null;
  export let people: Person[];
  export let onSend: (
    to: Person,
    paths: string[],
    message: string | null,
    fromId?: string | null
  ) => Promise<void>;
  export let onClose: () => void;

  let message = '';
  let sending = false;
  let choosing = recipient === null;
  let identities: IdentityInfo[] = [];
  let extAccounts: ExternalAccountInfo[] = [];
  let preferredExtAccounts: Record<string, string> = {};
  let defaultExtAccount = '';
  let fromId = '';

  onMount(async () => {
    if (isWeb) return;
    const [idRes, extRes] = await Promise.all([
      api.identitiesList().catch(() => null),
      api.externalAccountsList().catch(() => null),
    ]);
    identities = idRes?.identities ?? [];
    extAccounts = extRes?.accounts ?? [];
    preferredExtAccounts = extRes?.preferred_accounts ?? {};
    defaultExtAccount = extRes?.default ?? '';
    syncFromSelection(recipient);
  });

  function syncFromSelection(p: Person | null) {
    if (!p) return;
    if (p.kind === 'blip' && p.blip) {
      fromId = preferredExtAccounts[p.blip.user_id] ?? defaultExtAccount ?? '';
    } else {
      fromId = p.peer?.preferred_identity ?? '';
    }
  }

  async function addMore(folder = false) {
    const more = await pickFilesOrFolders(folder).catch(() => null);
    if (more) paths = [...new Set([...paths, ...more])];
  }

  function remove(p: string) {
    paths = paths.filter((x) => x !== p);
  }

  function choose(p: Person) {
    recipient = p;
    syncFromSelection(p);
    choosing = false;
  }

  async function send() {
    if (!recipient || paths.length === 0) return;
    sending = true;
    try {
      await onSend(recipient, paths, message.trim() || null, fromId || null);
    } finally {
      sending = false;
    }
  }

  function isFolder(p: string): boolean {
    return !/\.[^./\\]{1,8}$/.test(baseName(p));
  }
</script>

{#if choosing}
  <Sheet
    title="Send to…"
    {onClose}
    onBack={recipient ? () => (choosing = false) : null}
  >
    {#if people.length === 0}
      <p class="empty">Add someone first: their code, a link, or their Blip account.</p>
    {:else}
      <div class="group">
        {#each people as p (p.key)}
          <button type="button" class="cell" onclick={() => choose(p)}>
            <Avatar name={p.name} seed={p.key} size={36} online={p.online} />
            <span class="cell-main">
              <span class="cell-title">{p.name}</span>
              <span class="cell-sub">{p.kind === 'blip' ? 'Blip' : p.kind === 'bluetooth' ? 'Bluetooth' : p.plugin ? p.plugin.plugin : p.kind === 'nearby' ? 'Nearby' : p.online ? 'Online' : 'Device'}</span>
            </span>
          </button>
        {/each}
      </div>
    {/if}
  </Sheet>
{:else if recipient}
  <Sheet title="Send" {onClose}>
    <div class="group">
      <button type="button" class="cell" onclick={() => (choosing = true)}>
        <Avatar name={recipient.name} seed={recipient.key} size={36} online={recipient.online} />
        <span class="cell-main">
          <span class="cell-sub">To</span>
          <span class="cell-title">{recipient.name}</span>
        </span>
        <span class="btn plain">Change</span>
      </button>
    </div>

    <h3 class="group-title">{paths.length} {paths.length === 1 ? 'item' : 'items'}</h3>
    <div class="group files">
      {#each paths as p (p)}
        <div class="cell">
          <Icon name={isFolder(p) ? 'folder' : 'file'} size={18} />
          <span class="cell-main"><span class="cell-title">{baseName(p)}</span></span>
          <button type="button" class="icon-btn" aria-label="Remove {baseName(p)}" onclick={() => remove(p)}>
            <Icon name="close" size={16} />
          </button>
        </div>
      {/each}
      <button type="button" class="cell add" onclick={() => addMore()}>
        <Icon name="plus" size={18} />
        <span class="cell-main">Add files</span>
      </button>
      {#if canPickFolder}
        <button type="button" class="cell add" onclick={() => addMore(true)}>
          <Icon name="folder" size={18} />
          <span class="cell-main">Add a folder</span>
        </button>
      {/if}
    </div>

    <!-- Notes and identities are FileShare's: the others have neither. -->
    {#if recipient.kind === 'device' || recipient.kind === 'nearby'}
      {#if identities.length > 1}
        <div class="group" style="margin-top:16px">
          <label class="cell">
            <span class="cell-main"><span class="cell-title">Send as</span></span>
            <select class="input" style="width:auto" bind:value={fromId}>
              <option value="">Default identity</option>
              {#each identities as id (id.slug)}
                <option value={id.slug}>{id.label} ({id.fingerprint})</option>
              {/each}
            </select>
          </label>
        </div>
      {/if}
      <input class="input note" placeholder="Add a note (optional)" maxlength="500" bind:value={message} />
    {:else if recipient.kind === 'blip' && extAccounts.length > 1}
      <div class="group" style="margin-top:16px">
        <label class="cell">
          <span class="cell-main"><span class="cell-title">Send from account</span></span>
          <select class="input" style="width:auto" bind:value={fromId}>
            <option value="">Default account</option>
            {#each extAccounts as acct (acct.id)}
              <option value={acct.id}>{acct.email || acct.user_id}</option>
            {/each}
          </select>
        </label>
      </div>
    {/if}

    <svelte:fragment slot="footer">
      <button
        type="button"
        class="btn primary block"
        disabled={sending || paths.length === 0}
        onclick={send}
      >
        {sending ? 'Sending…' : recipient.kind === 'bluetooth' && !recipient.bluetooth ? 'Send via Bluetooth' : `Send to ${recipient.name}`}
      </button>
    </svelte:fragment>
  </Sheet>
{/if}

<style>
  .files {
    max-height: 40vh;
    overflow-y: auto;
  }

  .add {
    color: var(--accent);
  }

  .note {
    margin-top: 16px;
  }

  .empty {
    padding: 24px 8px;
    text-align: center;
    color: var(--text-2);
  }
</style>
