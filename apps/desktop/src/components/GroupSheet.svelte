<script lang="ts">
  // A group: make one, join one, see who's in it.
  import { onDestroy } from 'svelte';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import Sheet from './Sheet.svelte';
  import { follow, whileOpen } from '../lib/page';
  import { api } from '../lib/api';
  import { asPerson, everyoneIn, inGroups, nameIn, said } from '../lib/groups';
  import { isKeyed, networks } from '../lib/people';
  import type { Group, Person } from '../lib/types';

  /** Null: a new one. */
  export let group: Group | null;
  /** Everyone the user knows. */
  export let people: Person[];
  export let onChanged: () => Promise<void>;
  /** It's there now. */
  export let onMade: (to: string) => void = () => {};
  export let onSend: (p: Person) => void = () => {};
  export let onBlock: (peer: string, name: string) => void;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onClose: () => void;
  const close = whileOpen(() => onClose());
  const made = whileOpen((to: string) => onMade(to));

  let name = group?.name ?? '';
  let picked: string[] = [];
  let choosing = !group;
  let busy = false;
  let leaving = false;

  $: own = !!group && !group.owner;
  $: all = group ? everyoneIn(group) : [];
  /** Who isn't in it yet, and could be. */
  $: others = people.flatMap((person) => {
    const to = inGroups(person);
    return to && !all.some((p) => isKeyed(p.to)(person)) ? [{ to, person }] : [];
  });
  // It may change while this is open. What the user writes here stays.
  let known = name;
  $: if (group) [name, known] = follow(name, known, group.name);

  async function change(how: () => Promise<unknown>): Promise<boolean> {
    busy = true;
    try {
      await how();
      await onChanged();
      return true;
    } catch (e) {
      onNotify('error', String(e));
      return false;
    } finally {
      busy = false;
    }
  }

  // Closed with the keyboard, say: the field doesn't lose the focus first.
  onDestroy(rename);
  // What's pressed to leave the field works, so nothing is `busy` with it.
  let renamed = Promise.resolve();
  function rename() {
    const now = name.trim();
    if (!own || !now || now === group!.name) return;
    renamed = api.groupsChange(group!.to, { name: now }).then(onChanged, (e) => onNotify('error', String(e)));
  }

  async function done() {
    if (!group) {
      let to = '';
      if (await change(async () => ({ to } = await api.groupsCreate(name.trim(), picked)))) made(to);
    } else if (await change(() => api.groupsChange(group!.to, { add: picked }))) {
      choosing = false;
      picked = [];
    }
  }

  const remove = (to: string) => change(() => api.groupsChange(group!.to, { remove: [to] }));

  async function leave() {
    const { to } = group!;
    // Or saving it would come too late.
    name = group!.name;
    await renamed;
    if (await change(() => api.groupsLeave(to))) close();
  }
</script>

{#if choosing}
  <Sheet title={group ? `Add to ${group.name}` : 'New group'} onBack={group ? () => (choosing = false) : null} {onClose}>
    {#if !group}
      <input class="input" aria-label="Name" placeholder="Name of the group" maxlength="64" bind:value={name} />
      <p class="muted">
        Send files to everyone in it at once. Those who join see each other and pass on what they get, so everyone has it
        much sooner than from you alone. Who doesn’t join gets it from you.
      </p>
    {/if}
    {#if others.length === 0}
      <p class="muted">Everyone you know is in it.</p>
    {:else}
      <div class="group" style="margin-top:12px">
        {#each others as { to, person: p } (p.key)}
          <label class="cell">
            <Avatar name={p.name} seed={p.key} size={36} online={p.online} />
            <span class="cell-main">
              <span class="cell-title">{p.name}</span>
              <span class="cell-sub">{to.includes('://') ? `${networks(p)}: gets files from you` : networks(p)}</span>
            </span>
            <input type="checkbox" value={to} bind:group={picked} />
          </label>
        {/each}
      </div>
    {/if}
    <svelte:fragment slot="footer">
      <button type="button" class="btn primary block" disabled={busy || picked.length === 0 || !name.trim()} onclick={done}>
        {group ? 'Add' : 'Make the group'}
      </button>
    </svelte:fragment>
  </Sheet>
{:else if group}
  <Sheet title="" {onClose}>
    <div class="about">
      <Avatar name={name || group.name} seed={group.to} size={72} />
      <input
        class="name"
        aria-label="Name"
        readonly={!own}
        maxlength="64"
        bind:value={name}
        onblur={rename}
        onkeydown={(e) => e.key === 'Enter' && (e.currentTarget as HTMLInputElement).blur()}
      />
      {#if group.asks}
        <p class="muted">
          {nameIn(group.owner!)} invites you. If you join, everyone in the group sees that you’re in it, and your devices
          connect to each other: what’s sent to the group then arrives faster, as each passes on what they have. You’re
          still asked before you get any files. {nameIn(group.owner!)} can add others later: you’re told before you send them
          anything.
        </p>
        <div class="answer">
          <button type="button" class="btn" disabled={busy} onclick={leave}>No, thanks</button>
          <button type="button" class="btn primary" disabled={busy} onclick={() => change(() => api.groupsAnswer(group!.to, true))}>Join</button>
        </div>
        {#if !people.some(isKeyed(group.owner!.to))}
          <p class="muted">{nameIn(group.owner!)} isn’t in your contacts.</p>
          <button type="button" class="btn plain" disabled={busy} onclick={() => onBlock(group!.owner!.to, nameIn(group!.owner!))}>Block them</button>
        {/if}
      {:else}
        <button type="button" class="btn primary send" disabled={all.length === 0} onclick={() => onSend(asPerson(group!, people))}>
          <Icon name="send" size={18} /> Send files
        </button>
      {/if}
    </div>

    <h3 class="group-title">Who’s in it</h3>
    <div class="group">
      {#each all as p (p.to)}
        {@const they = people.find(isKeyed(p.to))}
        <div class="cell">
          <Avatar name={nameIn(p)} seed={they?.key ?? p.to} size={36} online={they?.online} />
          <span class="cell-main">
            <span class="cell-title">{nameIn(p)}</span>
            {#if own}
              <span class="cell-sub">{said(p)}</span>
            {:else if p === group.owner}
              <span class="cell-sub">Made the group</span>
            {:else if p.new}
              <span class="cell-sub">New</span>
            {/if}
          </span>
          {#if own}
            {#if p.shares === false}
              <button type="button" class="btn plain" disabled={busy} onclick={() => change(() => api.groupsChange(group!.to, { add: [p.to] }))}>Ask again</button>
            {/if}
            <button type="button" class="icon-btn" aria-label="Remove {nameIn(p)}" disabled={busy} onclick={() => remove(p.to)}>
              <Icon name="close" size={16} />
            </button>
          {/if}
        </div>
      {/each}
      {#if own && others.length > 0}
        <button type="button" class="cell add" onclick={() => (choosing = true)}>
          <Icon name="plus" size={18} />
          <span class="cell-main">Add people</span>
        </button>
      {/if}
    </div>

    {#if !group.asks}
      <div class="group" style="margin-top:16px">
        {#if leaving}
          <div class="cell">
            <span class="cell-main">
              <span class="cell-title">{own ? 'Delete the group for everyone?' : `Leave ${group.name}?`}</span>
              {#if !own}
                <span class="cell-sub">
                  You’re not seen in it any more, and pass nothing on. {nameIn(group.owner!)} can still offer you what they send to the group.
                </span>
              {/if}
            </span>
            <button type="button" class="btn" onclick={() => (leaving = false)}>Keep</button>
            <button type="button" class="btn danger" disabled={busy} onclick={leave}>{own ? 'Delete' : 'Leave'}</button>
          </div>
        {:else}
          <button type="button" class="cell danger-text" onclick={() => (leaving = true)}>{own ? 'Delete group' : 'Leave group'}</button>
        {/if}
      </div>
    {/if}
  </Sheet>
{/if}

<style>
  .about {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    padding-bottom: 8px;
    text-align: center;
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

  .name:focus:not([readonly]) {
    background: var(--surface);
  }

  .input + .muted {
    margin-top: 12px;
  }

  .send {
    margin-top: 10px;
    min-width: 180px;
  }

  .answer {
    display: flex;
    gap: 10px;
    margin-top: 10px;
  }

  .add {
    color: var(--accent);
  }

  .danger-text {
    color: var(--danger);
    justify-content: center;
    font-weight: 500;
  }
</style>
