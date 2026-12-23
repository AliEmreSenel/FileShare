<script lang="ts">
  import { api } from '../lib/api';
  import type { Plugin, PluginAction, PluginOffer } from '../lib/types';

  export let plugins: Plugin[];
  export let onChanged: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;

  let adding = false;
  let from = '';
  let busy = false;
  let offer: PluginOffer | null = null;
  /** The plugin waiting for "Remove" to be confirmed. */
  let removing: string | null = null;

  async function run(what: () => Promise<unknown>) {
    busy = true;
    try {
      await what();
    } catch (e) {
      onNotify('error', String(e));
    }
    busy = false;
  }

  const fetchIt = (e: SubmitEvent) => {
    e.preventDefault();
    void run(async () => (offer = await api.pluginFetch(from.trim())));
  };

  const install = (o: PluginOffer) =>
    run(async () => {
      await api.pluginInstall(o.token);
      offer = null;
      adding = false;
      from = '';
      await onChanged();
      onNotify('success', `${o.name} is installed.`);
    });

  const remove = (id: string) =>
    run(async () => {
      await api.pluginRemove(id);
      removing = null;
      await onChanged();
    });

  const set = (p: Plugin, a: PluginAction, on: boolean) =>
    run(async () => {
      await api.pluginAct(p.id, a.id, on).finally(onChanged);
    });
</script>

<h3 class="group-title">Plugins</h3>
{#each plugins as p (p.id)}
  <div class="group">
    <div class="cell">
      <span class="cell-main">
        <span class="cell-title">{removing === p.id ? `Remove ${p.name}?` : p.name}</span>
        <span class="cell-sub">
          {#if p.view.problem}<b>{p.view.problem}</b>{:else}{p.description}{/if} · {p.version}
        </span>
      </span>
      {#if removing === p.id}
        <button type="button" class="btn" onclick={() => (removing = null)}>Keep</button>
        <button type="button" class="btn danger" disabled={busy} onclick={() => remove(p.id)}>Remove</button>
      {:else}
        <button type="button" class="btn plain" onclick={() => (removing = p.id)}>Remove</button>
      {/if}
    </div>
    {#each p.view.actions.filter((a) => a.on !== null) as a (a.id)}
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">{a.title}</span>
          <span class="cell-sub">{a.detail}</span>
        </span>
        <span class="switch">
          <input type="checkbox" checked={a.on} disabled={busy} onchange={(e) => set(p, a, e.currentTarget.checked)} />
          <span></span>
        </span>
      </label>
    {/each}
  </div>
{/each}

<div class="group">
  {#if offer}
    <div class="offer">
      <b>{offer.name} {offer.version}</b>
      {#if offer.installed}<span class="muted">replaces {offer.installed}</span>{/if}
      {#if offer.description}<p>{offer.description}</p>{/if}
      <p class="muted from">{offer.from}</p>
      <p class="muted">
        A plugin is a program and can do whatever you can on this computer. Only install it if you trust who made it.
      </p>
      <span class="buttons">
        <button type="button" class="btn" onclick={() => (offer = null)}>Cancel</button>
        <button type="button" class="btn primary" disabled={busy} onclick={() => offer && install(offer)}>
          {busy ? 'Installing…' : 'Install'}
        </button>
      </span>
    </div>
  {:else if adding}
    <form class="offer" onsubmit={fetchIt}>
      <label for="plugin-from">Where is it?</label>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="plugin-from" class="input" placeholder="GitHub project or link" autocomplete="off" spellcheck="false" autofocus bind:value={from} />
      <span class="buttons">
        <button type="button" class="btn" onclick={() => (adding = false)}>Cancel</button>
        <button type="submit" class="btn primary" disabled={busy || !from.trim()}>{busy ? 'Getting it…' : 'Continue'}</button>
      </span>
    </form>
  {:else}
    <button type="button" class="cell tap" onclick={() => (adding = true)}>
      <span class="cell-main">
        <span class="cell-title">Add a plugin</span>
        <span class="cell-sub">Other ways to send and receive, made by others</span>
      </span>
    </button>
  {/if}
</div>

<style>
  .group + .group {
    margin-top: 12px;
  }

  .offer {
    padding: 14px 16px;
  }

  .offer .input {
    margin-top: 8px;
  }

  .offer p {
    margin: 6px 0 0;
    font-size: 14px;
  }

  .from {
    overflow-wrap: anywhere;
  }

  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 12px;
  }
</style>
