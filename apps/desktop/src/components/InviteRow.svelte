<script lang="ts">
  // Someone asks the user to be in a group.
  import Row from './Row.svelte';
  import { listed, nameIn } from '../lib/groups';
  import type { Group } from '../lib/types';

  export let group: Group;
  export let onOpen: () => void;
  export let onAnswer: (yes: boolean) => void;

  $: others = group.people.map(nameIn);
</script>

<Row
  name={group.name}
  seed={group.to}
  attention
  line="{nameIn(group.owner!)} invites you{others.length > 0 ? `, with ${listed(others)} in it` : ''}"
  {onOpen}
>
  {#snippet title()}<bdi>{group.name}</bdi><span class="via"> · Group</span>{/snippet}
  {#snippet actions()}
    <button type="button" class="btn" onclick={() => onAnswer(false)}>No, thanks</button>
    <button type="button" class="btn primary" onclick={() => onAnswer(true)}>Join</button>
  {/snippet}
</Row>
