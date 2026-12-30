<script lang="ts">
  import { tick, type Snippet } from 'svelte';

  export let title: string;
  export let on: boolean;
  export let disabled = false;
  export let onSet: (on: boolean) => Promise<unknown>;
  /** More about it. */
  export let children: Snippet | null = null;

  let box: HTMLInputElement;
  async function set() {
    await onSet(box.checked);
    await tick();
    // It stays as it was clicked, also if that couldn't be done.
    if (box) box.checked = on;
  }
</script>

<label class="cell">
  <span class="cell-main">
    <span class="cell-title">{title}</span>
    {#if children}<span class="cell-sub">{@render children()}</span>{/if}
  </span>
  <span class="switch">
    <input type="checkbox" bind:this={box} checked={on} {disabled} onchange={set} />
    <span></span>
  </span>
</label>

<style>
  .cell-title {
    white-space: normal;
  }
</style>
