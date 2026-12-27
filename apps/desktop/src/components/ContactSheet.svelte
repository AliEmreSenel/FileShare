<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import { follow, whileOpen } from '../lib/page';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import ModuleActions from './ModuleActions.svelte';
  import { api } from '../lib/api';
  import { formatLimit, LIMIT_PRESETS, splitSasWords } from '../lib/format';
  import { nameOf, networks, wayLabel } from '../lib/people';
  import type { IdentityInfo, Person, RateLimits } from '../lib/types';

  export let person: Person;
  export let onChanged: () => Promise<void>;
  export let onSend: (p: Person) => void;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onClose: () => void;
  const close = whileOpen(() => onClose());
  export let onBack: (() => void) | null = null;
  /** All ways to them, if `person` is only one of those. */
  export let among: Person[] = [];
  /** Show one of the ways to reach them. */
  export let onOpen: (way: Person) => void = () => {};
  /** From now on they're reached this way. */
  /** Whether that worked. */
  export let onUse: (way: Person) => Promise<boolean> = async () => true;
  /** Say who else they are. */
  export let onSame: (() => void) | null = null;
  /** Say that it's someone else. */
  export let onSplit: (() => void) | null = null;

  let name = person.name;
  let words: string[] = [];
  /** Also once it's verified: they may still have to look. */
  let showWords = false;
  let confirmRemove = false;
  let identities: IdentityInfo[] = [];
  let preferredIdentity = person.peer?.preferred_identity ?? '';

  $: ways = person.ways ?? [person];
  $: peerId = person.ways ? null : (person.peer?.peer ?? null);
  /** Only devices can be given a name. */
  $: renamed = nameOf(ways);
  /** What this is about, where it isn't about all of them. */
  $: label = among.length > 1 && !person.ways ? wayLabel(person, among) : person.name;
  // It may change while this is open, on their device too. What the user writes
  // here stays.
  let known = name;
  $: [name, known] = follow(name, known, person.name);

  /** How often something couldn't be changed: what's shown starts over then, as
   * a switch stays as it was clicked otherwise. */
  let refused = 0;

  /** They depend on which of the user's identities they know. */
  async function loadWords() {
    words = splitSasWords(await api.peerSas(peerId!).catch(() => ''));
  }

  onMount(async () => {
    if (peerId) {
      await loadWords();
      const idRes = await api.identitiesList().catch(() => null);
      identities = idRes?.identities ?? [];
    }
  });

  // Closed with the keyboard, say: the field doesn't lose the focus first.
  onDestroy(saveName);

  async function saveName() {
    const n = name.trim();
    if (!n || n === person.name) return;
    try {
      if (renamed) await api.updatePeer({ peer: renamed, name: n });
      await onChanged();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  /** From where files aren't taken without asking, whatever is said here. */
  $: unsure = ways.filter((w) => !w.sure);

  async function setAccept(on: boolean) {
    try {
      await api.peopleAccept(person.way, on);
      await onChanged();
    } catch (e) {
      refused++;
      onNotify('error', String(e));
    }
  }

  async function setFlag(patch: {
    verified?: boolean;
    preferred_identity?: string | null;
  }) {
    if (!peerId) return;
    try {
      await api.updatePeer({ peer: peerId, ...patch });
      await onChanged();
      if (patch.verified !== undefined) person = { ...person, verified: patch.verified };
      if (patch.preferred_identity !== undefined) await loadWords();
    } catch (e) {
      preferredIdentity = person.peer?.preferred_identity ?? '';
      refused++;
      onNotify('error', String(e));
    }
  }

  // Speed limits for everything exchanged with this device.
  let limits: RateLimits = { ...(person.peer?.limits ?? {}) };
  const choices = (cur?: number | null) => [...new Set([...LIMIT_PRESETS, ...(cur ? [cur] : [])])].sort((a, b) => a - b);
  async function setLimit(dir: 'upload' | 'download', v: string) {
    if (!peerId) return;
    const before = limits;
    limits = { ...limits, [dir]: v ? Number(v) : null };
    try {
      await api.updatePeer({ peer: peerId, limits });
      await onChanged();
    } catch (e) {
      limits = before;
      onNotify('error', String(e));
    }
  }

  async function remove(block = false) {
    try {
      if (peerId && block) await api.blockPeer(peerId, true);
      else if (peerId) await api.removePeer(peerId);
      // Or saving it would bring them back.
      name = person.name;
      await onChanged();
      if (block) onNotify('info', `Blocked ${label}. Unblock in Settings.`);
      close();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  $: detail = person.ways
    ? networks(person)
    : person.module
    ? [person.module.of.name, person.module.detail].filter(Boolean).join(' · ')
    : person.online
      ? 'Connected now'
      : 'FileShare device';
</script>

<Sheet title="" {onClose} {onBack}>
  <div class="head">
    <Avatar name={name || person.name} seed={person.key} size={72} online={person.online} />
    <input
      class="name"
      aria-label="Name"
      readonly={!renamed}
      bind:value={name}
      onblur={saveName}
      onkeydown={(e) => e.key === 'Enter' && (e.currentTarget as HTMLInputElement).blur()}
    />
    <p class="muted">{detail}</p>
    <button type="button" class="btn primary send" onclick={() => onSend(person)}>
      <Icon name="send" size={18} /> Send files
    </button>
  </div>

  {#if person.ways}
    <h3 class="group-title">Ways to reach {person.name}</h3>
    <div class="group">
      {#each person.ways as w, i (w.way)}
        <div class="cell">
          <label class="way">
            {#key refused}
              <input type="radio" name="way" checked={i === 0} onchange={async () => (await onUse(w)) || refused++} />
            {/key}
            <span class="cell-main">
              <span class="cell-title">{wayLabel(w, ways)}</span>
              <span class="cell-sub">{[i === 0 && 'Your files go here', w.online && 'online'].filter(Boolean).join(', ')}</span>
            </span>
          </label>
          <button type="button" class="icon-btn" aria-label="About {wayLabel(w, ways)}" onclick={() => onOpen(w)}>
            <Icon name="more" size={18} />
          </button>
        </div>
      {/each}
    </div>
  {/if}

  {#if peerId}
    {#if !person.verified && words.length > 0}
      <h3 class="group-title">Safety check</h3>
      <div class="group sas">
        <p class="muted">Compare these words with the ones on your page in their list of people. If they match, nobody is in between.</p>
        <div class="words">{#each words as w}<span>{w}</span>{/each}</div>
        <button type="button" class="btn plain" onclick={() => setFlag({ verified: true })}>They match</button>
      </div>
    {:else if person.verified}
      <button type="button" class="verified" onclick={() => (showWords = !showWords)} aria-expanded={showWords}>
        <Icon name="shield" size={16} /> Verified · {showWords ? 'hide' : 'show'} the safety words
      </button>
      {#if showWords}
        <div class="group sas">
          <p class="muted">You said that these are also on your page in their list of people.</p>
          <div class="words">{#each words as w}<span>{w}</span>{/each}</div>
          <button type="button" class="btn plain" onclick={() => setFlag({ verified: false })}>They don’t match</button>
        </div>
      {/if}
    {/if}

  {/if}

  {#key refused}
    {#if !onBack || (peerId && identities.length > 1)}
    <div class="group" style="margin-top:16px">
      {#if !onBack}
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">Accept files automatically</span>
          <span class="cell-sub">
            {#if unsure.length === ways.length}
              {person.module ? `Not possible through ${networks(person)}` : 'Only for verified devices: do the safety check first'}
            {:else if unsure.length > 0}
              Not from {unsure.map((w) => wayLabel(w, ways)).join(', ')}, which isn’t verified
            {:else}
              Skip the question when {person.name} sends
            {/if}
          </span>
        </span>
        <span class="switch">
          <input
            type="checkbox"
            disabled={unsure.length === ways.length}
            checked={ways[0].accepts && unsure.length < ways.length}
            onchange={(e) => setAccept(e.currentTarget.checked)}
          />
          <span></span>
        </span>
      </label>
      {/if}
      {#if peerId && identities.length > 1}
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
    {/if}
  {/key}

  {#if peerId}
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

  {#if onSame || onSplit}
    <div class="group" style="margin-top:16px">
      {#if onSame}
        <button type="button" class="cell" onclick={onSame}>
          <span class="cell-main">
            <span class="cell-title">Same person as…</span>
            <span class="cell-sub">If you have {person.name} in this list twice</span>
          </span>
        </button>
      {/if}
      {#if onSplit}
        <button type="button" class="cell" onclick={onSplit}>
          <span class="cell-main">
            <span class="cell-title">Not the same person</span>
            <span class="cell-sub">Show {label} on its own</span>
          </span>
        </button>
      {/if}
    </div>
  {/if}

  {#if person.ways}
    <!-- Each way has its own. -->
  {:else if person.module}
    {#if person.module.actions.length > 0}
      <div class="group" style="margin-top:16px">
        <ModuleActions module={person.module.of.id} actions={person.module.actions} {onChanged} {onNotify} />
      </div>
    {/if}
  {:else}
  <div class="group" style="margin-top:16px">
    {#if confirmRemove}
      <div class="cell confirm">
        <span class="cell-main">
          <span class="cell-title">Remove {label}?</span>
          {#if peerId}
            <span class="cell-sub">Removed, they can still reach you as a new device. Blocked, they can't connect or send, and what's still going on with them ends.</span>
          {/if}
        </span>
        <button type="button" class="btn" onclick={() => (confirmRemove = false)}>Keep</button>
        {#if peerId}
          <button type="button" class="btn danger" onclick={() => remove(true)}>Block</button>
        {/if}
        <button type="button" class="btn danger" onclick={() => remove()}>Remove</button>
      </div>
    {:else}
      <button type="button" class="cell danger-text" onclick={() => (confirmRemove = true)}>
        {among.length > 1 ? 'Remove this device' : 'Remove contact'}
      </button>
    {/if}
  </div>
  {/if}
</Sheet>

<style>
  .cell-title {
    white-space: normal;
  }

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
    width: 100%;
    padding: 0;
    border: none;
    background: none;
    color: var(--ok);
    font-weight: 600;
    margin: 6px 0 10px;
  }

  .way {
    display: flex;
    align-items: center;
    gap: 12px;
    flex: 1;
    min-width: 0;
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
