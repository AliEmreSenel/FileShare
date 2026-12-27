<script lang="ts">
  // Someone the user knows: who they are, one of the ways to them, or whoever
  // else they are.
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import ContactSheet from './ContactSheet.svelte';
  import Sheet from './Sheet.svelte';
  import { api } from '../lib/api';
  import { nameFor, nameOf, networks } from '../lib/people';
  import type { Person } from '../lib/types';

  export let person: Person;
  /** Everyone, to say who's the same. */
  export let people: Person[];
  export let onChanged: () => Promise<void>;
  export let onSend: (p: Person) => void;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onClose: () => void;

  let opened: string | null = null;
  let choosing = false;
  /** Who may be the same. One tap doesn't make them so. */
  let same: Person | null = null;
  $: ways = person.ways ?? [person];
  $: one = person.ways?.find((w) => w.way === opened) ?? null;
  $: others = people.filter((p) => p.key !== person.key);

  async function change(how: () => Promise<unknown>): Promise<boolean> {
    try {
      await how();
      await onChanged();
      opened = null;
      choosing = false;
      same = null;
      return true;
    } catch (e) {
      onNotify('error', String(e));
      return false;
    }
  }

  const join = (all: Person[]) => change(() => api.peopleJoin(all.map((w) => w.way)));

  /** The others are `person`: that's their name, too. */
  const joinWith = (p: Person) =>
    change(async () => {
      const all = [...ways, ...(p.ways ?? [p])];
      await api.peopleJoin(all.map((w) => w.way));
      const now = (await api.peopleList()).find((k) => k.ways.some((w) => w.to === person.way));
      const [peer, name] = [nameOf(all), nameFor(person, now)];
      if (peer && name) await api.updatePeer({ peer, name });
    });
</script>

{#if choosing}
  <Sheet title="Who else is {person.name}?" onBack={() => ((choosing = false), (same = null))} {onClose}>
    <p class="muted">They become one person here, called {person.name}. You choose which way your files go.</p>
    <div class="group" style="margin-top:12px">
      {#each others as p (p.key)}
        <button type="button" class="cell" aria-pressed={same?.key === p.key} onclick={() => (same = p)}>
          <Avatar name={p.name} seed={p.key} size={36} online={p.online} />
          <span class="cell-main">
            <span class="cell-title">{p.name}</span>
            <span class="cell-sub">{networks(p)}</span>
          </span>
          {#if same?.key === p.key}<Icon name="check" size={18} />{/if}
        </button>
      {/each}
    </div>
    <svelte:fragment slot="footer">
      <button type="button" class="btn primary block" disabled={!same} onclick={() => joinWith(same!)}>
        {same ? `${same.name} is ${person.name}` : 'Choose someone'}
      </button>
    </svelte:fragment>
  </Sheet>
{:else}
  {#key opened}
    <ContactSheet
      person={one ?? person}
      {onChanged}
      {onSend}
      {onNotify}
      {onClose}
      among={ways}
      onBack={one && (() => (opened = null))}
      onOpen={(w) => (opened = w.way)}
      onUse={(w) => join([w, ...ways.filter((o) => o !== w)])}
      onSame={one || others.length === 0 ? null : () => (choosing = true)}
      onSplit={one && (() => change(() => api.peopleSplit(one!.way)))}
    />
  {/key}
{/if}
