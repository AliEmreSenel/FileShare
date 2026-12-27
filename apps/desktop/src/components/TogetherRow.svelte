<script lang="ts" module>
  // It stays open once it's done, which is in another list.
  const opened = new Set<string>();
</script>

<script lang="ts">
  // The same files, sent to several at once: one row, with one for each inside.
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import Row from './Row.svelte';
  import { isLive, listed, progressOf } from '../lib/groups';
  import type { TransferSummary } from '../lib/types';
  import { modules, peerLabel } from '../lib/via';

  export let all: TransferSummary[];
  export let speed = 0;
  export let row: Snippet<[TransferSummary]>;
  export let onCancel: (id: string) => void;
  export let onRemove: (id: string) => void;

  const id = all[0].shared!.id;
  let open = opened.has(id);
  function toggle() {
    open = !open;
    if (open) opened.add(id);
    else opened.delete(id);
  }
  $: names = listed(all.map((t) => peerLabel(t, $modules)));
  $: live = all.filter(isLive);
  $: progress = progressOf(all, speed);
</script>

<Row
  name={names}
  seed={all[0].shared!.id}
  badge={live.length > 0 ? null : progress.failed ? 'failed' : 'done'}
  pct={progress.pct}
  hashing={progress.hashing}
  bad={progress.failed}
  line={progress.line}
  expanded={open}
  onOpen={toggle}
>
  {#snippet title()}To <bdi>{names}</bdi>{/snippet}
  {#snippet actions()}
    <button
      type="button"
      class="icon-btn"
      aria-label={live.length > 0 ? 'Cancel for everyone' : 'Remove from list'}
      onclick={() => (live.length > 0 ? live.forEach((t) => onCancel(t.id)) : all.forEach((t) => onRemove(t.id)))}
    >
      <Icon name="close" size={18} />
    </button>
  {/snippet}
</Row>
{#if open}
  <div class="each">{#each all as t (t.id)}{@render row(t)}{/each}</div>
{/if}

<style>
  .each {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 8px;
    padding-left: 20px;
  }
</style>
