<script lang="ts">
  // What the user can do with a module, or with someone it reaches: switches,
  // lines to type and buttons, as cells of a group.
  import Icon from './Icon.svelte';
  import { api } from '../lib/api';
  import type { ModuleAction } from '../lib/types';

  export let module: string;
  export let actions: ModuleAction[];
  export let onChanged: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;

  let busy = false;
  let typed: Record<string, string> = {};

  async function act(a: ModuleAction, how: { on?: boolean; text?: string } = {}) {
    busy = true;
    try {
      await api.moduleAct(module, a.id, how);
      delete typed[a.id];
    } catch (e) {
      onNotify('error', String(e));
    }
    await onChanged();
    busy = false;
  }

  function submit(e: SubmitEvent, a: ModuleAction) {
    e.preventDefault();
    void act(a, { text: typed[a.id].trim() });
  }
</script>

{#each actions as a (a.id)}
  {#if a.input}
    <form class="cell" onsubmit={(e) => submit(e, a)}>
      <span class="cell-main">
        <span class="line">
          <input
            class="input"
            type={a.input.kind === 'email' ? 'email' : 'text'}
            inputmode={a.input.kind === 'code' ? 'numeric' : undefined}
            autocomplete={a.input.kind === 'code' ? 'one-time-code' : undefined}
            autocapitalize="off"
            spellcheck="false"
            placeholder={a.input.hint}
            aria-label={a.input.hint}
            bind:value={typed[a.id]}
          />
          <button type="submit" class="btn primary" disabled={busy || a.busy || !typed[a.id]?.trim()}>{a.title}</button>
        </span>
        {#if a.detail}<span class="cell-sub">{a.detail}</span>{/if}
      </span>
    </form>
  {:else if a.on !== null}
    <label class="cell">
      <span class="cell-main">
        <span class="cell-title">{a.title}</span>
        <span class="cell-sub">{a.detail}</span>
      </span>
      <span class="switch">
        <input type="checkbox" checked={a.on} disabled={busy} onchange={(e) => act(a, { on: e.currentTarget.checked })} />
        <span></span>
      </span>
    </label>
  {:else}
    <button type="button" class="cell tap" disabled={busy || a.busy} onclick={() => act(a)}>
      <span class="icon"><Icon name="plug" size={20} /></span>
      <span class="cell-main">
        <span class="cell-title">{a.title}</span>
        <span class="cell-sub">{a.detail}</span>
      </span>
    </button>
  {/if}
{/each}

<style>
  .line {
    display: flex;
    gap: 8px;
  }

  .line .input {
    flex: 1;
    min-width: 0;
  }

  .icon {
    display: grid;
    place-items: center;
    width: 42px;
    height: 42px;
    flex: none;
    border-radius: 50%;
    background: var(--accent-soft);
    color: var(--accent);
  }
</style>
