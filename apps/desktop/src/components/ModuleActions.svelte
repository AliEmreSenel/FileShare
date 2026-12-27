<script lang="ts">
  // What the user can do with a module, or with someone it reaches: switches,
  // lines to type and buttons, as cells of a group.
  import Icon from './Icon.svelte';
  import { api } from '../lib/api';
  import type { ModuleAction } from '../lib/types';

  export let module: string;
  export let actions: ModuleAction[];
  /** Small, on the stage's color: what `detail` says is in the tooltips. */
  export let compact = false;
  export let onChanged: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;

  let busy = false;
  let typed: Record<string, string> = {};
  /** How often something couldn't be changed: a switch starts over then, as it
   * stays as it was clicked otherwise. */
  let refused = 0;

  async function act(a: ModuleAction, how: { on?: boolean; text?: string } = {}) {
    busy = true;
    try {
      await api.moduleAct(module, a.id, how);
      delete typed[a.id];
    } catch (e) {
      refused++;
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
  {#if compact && a.input}
    <form class="chip field" title={a.detail || null} onsubmit={(e) => submit(e, a)}>
      <input
        type={a.input.kind === 'email' ? 'email' : 'text'}
        inputmode={a.input.kind === 'code' ? 'numeric' : undefined}
        autocomplete={a.input.kind === 'code' ? 'one-time-code' : undefined}
        autocapitalize="off"
        spellcheck="false"
        placeholder={a.input.hint}
        aria-label={a.input.hint}
        style:width="{Math.min(Math.max(a.input.hint.length + 1, 14), 30)}ch"
        bind:value={typed[a.id]}
      />
      <button type="submit" disabled={busy || a.busy || !typed[a.id]?.trim()}>{a.title}</button>
    </form>
  {:else if compact}
    <button
      type="button"
      class="chip"
      class:on={a.on}
      title={a.detail || null}
      aria-pressed={a.on ?? undefined}
      disabled={busy || a.busy}
      onclick={() => act(a, a.on === null ? {} : { on: !a.on })}
    >
      {#if a.on}<Icon name="check" size={14} />{/if}
      {a.title}
    </button>
  {:else if a.input}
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
        {#key refused}
          <input type="checkbox" checked={a.on} disabled={busy} onchange={(e) => act(a, { on: e.currentTarget.checked })} />
        {/key}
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

  .chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 100%;
    min-height: 34px;
    padding: 0 13px;
    border: none;
    border-radius: 99px;
    background: rgba(255, 255, 255, 0.15);
    color: #fff;
    font: inherit;
    font-size: 13px;
    font-weight: 600;
  }

  button.chip:hover:not(:disabled) {
    background: rgba(255, 255, 255, 0.24);
  }

  .chip.on {
    background: #fff;
    color: var(--stage);
  }

  button.chip.on:hover:not(:disabled) {
    background: rgba(255, 255, 255, 0.88);
  }

  .chip:disabled {
    cursor: default;
    opacity: 0.7;
  }

  .field {
    padding: 0 4px 0 13px;
  }

  .field:focus-within {
    outline: 2px solid #fff;
  }

  .field input {
    min-width: 0;
    border: none;
    outline: none;
    background: none;
    color: inherit;
    font: inherit;
    font-weight: 400;
  }

  .field input::placeholder {
    color: rgba(255, 255, 255, 0.8);
  }

  .field button {
    flex: none;
    min-height: 26px;
    padding: 0 11px;
    border: none;
    border-radius: 99px;
    background: rgba(255, 255, 255, 0.22);
    color: inherit;
    font: inherit;
    font-weight: 600;
  }

  .field button:disabled {
    cursor: default;
    background: none;
    color: rgba(255, 255, 255, 0.8);
  }
</style>
