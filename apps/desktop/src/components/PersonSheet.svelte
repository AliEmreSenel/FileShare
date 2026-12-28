<script lang="ts">
  // Someone the user knows: who they are, or whoever else they are.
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

  let choosing = false;
  /** Who may be the same. One tap doesn't make them so. */
  let same: Person | null = null;
  $: ways = person.ways ?? [person];
  $: others = people.filter((p) => p.key !== person.key);

  /** The others are `person`: that's their name, too. */
  async function joinWith(p: Person) {
    try {
      const all = [...ways, ...(p.ways ?? [p])];
      await api.peopleJoin(all.map((w) => w.way));
      const now = (await api.peopleList()).find((k) => k.ways.some((w) => w.to === person.way));
      const [peer, name] = [nameOf(all), nameFor(person, now)];
      if (peer && name) await api.updatePeer({ peer, name });
      await onChanged();
      choosing = false;
      same = null;
    } catch (e) {
      onNotify('error', String(e));
    }
  }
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
    {#snippet footer()}
      <button type="button" class="btn primary block" disabled={!same} onclick={() => joinWith(same!)}>
        {same ? `${same.name} is ${person.name}` : 'Choose someone'}
      </button>
    {/snippet}
  </Sheet>
{:else}
  <ContactSheet {person} {onChanged} {onSend} {onNotify} {onClose} onSame={others.length === 0 ? null : () => (choosing = true)} />
{/if}
