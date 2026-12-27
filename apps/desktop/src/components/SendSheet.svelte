<script lang="ts">
  import { onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import { api, baseName, canPickFolder, pickFilesOrFolders } from '../lib/api';
  import type { IdentityInfo, Module, Person } from '../lib/types';
  import { listed, nameIn, newIn } from '../lib/groups';
  import { through, wayLabel } from '../lib/people';
  import { changers, modules } from '../lib/via';

  export let paths: string[];
  export let recipient: Person | null;
  export let message = '';
  export let people: Person[];
  /** The line under someone's name. */
  export let about: (p: Person) => string;
  export let onSend: (
    to: Person,
    paths: string[],
    message: string | null,
    fromId?: string | null,
    modules?: string[] | null
  ) => Promise<void>;
  export let onAdd: () => void;
  export let onClose: () => void;

  let sending = false;
  let choosing = false;
  $: if (!recipient) choosing = true;
  let identities: IdentityInfo[] = [];
  let fromId = '';
  /** Which modules change these files, where that's not as it always is. */
  let picked: Record<string, boolean> = {};
  $: changing = changers($modules, !!recipient?.module);
  const uses = (m: Module, picked: Record<string, boolean>) => picked[m.id] ?? !!m.always;

  onMount(async () => {
    identities = (await api.identitiesList().catch(() => null))?.identities ?? [];
    syncFromSelection(recipient);
  });

  function syncFromSelection(p: Person | null) {
    if (p) fromId = p.peer?.preferred_identity ?? '';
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
      const chosen = Object.keys(picked).length > 0 ? changing.filter((m) => uses(m, picked)).map((m) => m.id) : null;
      await onSend(recipient, paths, message.trim() || null, (!recipient.group && fromId) || null, chosen);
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
      <p class="empty">Add someone first: with their code or a link.</p>
      <button type="button" class="btn primary block" onclick={onAdd}>Add someone</button>
    {:else}
      <div class="group">
        {#each people as p (p.key)}
          <button type="button" class="cell" onclick={() => choose(p)}>
            <Avatar name={p.name} seed={p.key} size={36} online={p.online} />
            <span class="cell-main">
              <span class="cell-title">{p.name}</span>
              <span class="cell-sub">{about(p)}</span>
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
      {#if recipient.group && newIn(recipient.group).length > 0}
        <p class="cell cell-sub">
          New in this group: {listed(newIn(recipient.group).map(nameIn))}, added by {nameIn(recipient.group.owner!)}. They get this too.
        </p>
      {/if}
      {#if recipient.ways}
        <label class="cell">
          <span class="cell-main"><span class="cell-title">Over</span></span>
          <select class="input way" value={recipient.way} onchange={(e) => choose(through(recipient!, recipient!.ways!.find((w) => w.way === e.currentTarget.value)!))}>
            {#each recipient.ways as w (w.way)}
              <option value={w.way}>{wayLabel(w, recipient.ways)}{w.online ? ' (online)' : ''}</option>
            {/each}
          </select>
        </label>
      {/if}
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

    <!-- Notes and identities are FileShare's: modules have neither. -->
    {#if !recipient.module}
      <!-- A group knows one of the user's. -->
      {#if identities.length > 1 && !recipient.group}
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
      <input class="input note" placeholder="Add a note (optional)" maxlength="1365" bind:value={message} />
    {/if}

    {#if changing.length > 0}
      <h3 class="group-title">Before it’s sent</h3>
      <div class="group">
        {#each changing as m (m.id)}
          <label class="cell">
            <span class="cell-main">
              <span class="cell-title">{m.name}</span>
              <span class="cell-sub what">{#if m.view.problem}<b>{m.view.problem}</b>{:else}{m.description}{/if}</span>
            </span>
            <span class="switch">
              <input type="checkbox" checked={uses(m, picked)} onchange={(e) => (picked[m.id] = e.currentTarget.checked)} />
              <span></span>
            </span>
          </label>
        {/each}
      </div>
    {/if}

    <svelte:fragment slot="footer">
      <button
        type="button"
        class="btn primary block"
        disabled={sending || paths.length === 0}
        onclick={send}
      >
        {sending ? 'Sending…' : `Send to ${recipient.name}`}
      </button>
    </svelte:fragment>
  </Sheet>
{/if}

<style>
  .way {
    width: auto;
    max-width: 65%;
  }

  .what {
    white-space: normal;
  }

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
