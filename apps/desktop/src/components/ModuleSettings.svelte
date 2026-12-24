<script lang="ts">
  import ModuleActions from './ModuleActions.svelte';
  import { onMount } from 'svelte';
  import { api, pickFilesOrFolders } from '../lib/api';
  import type { Module, ModuleOffer, ModuleWords } from '../lib/types';
  import { modules } from '../lib/via';

  export let onChanged: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;

  let canAdd = false;
  let words: ModuleWords = { types: [], capabilities: [], needs: [] };
  onMount(async () => {
    canAdd = await api.moduleCanAdd().catch(() => false);
    words = await api.moduleWords().catch(() => words);
  });

  /** Nothing to set here: what FileShare connects and finds devices with. */
  const quiet = ({ built_in, view: v }: Module) =>
    built_in && !v.problem && !v.note && v.people.length + v.actions.length === 0;
  $: shown = $modules.filter((m) => !quiet(m));
  $: parts = $modules.filter(quiet);

  /** What it is and may do, in words. */
  function facts(m: Module, words: ModuleWords): [string, string][] {
    const say = (of: keyof ModuleWords, names: string[]) =>
      names.map((n) => words[of].find((w) => w.name === n)?.says ?? n).join(' · ');
    const all: [string, string][] = [
      ['Type', say('types', [m.type])],
      ['Can', say('capabilities', m.capabilities)],
      ['Allowed', say('needs', m.needs) || (m.built_in ? '' : 'Only the files you send with it')],
      ['Version', `${m.version}, for interface ${m.interface}`],
      ['From', m.homepage ?? ''],
    ];
    return all.filter(([, what]) => what);
  }

  let adding = false;
  let from = '';
  let busy = false;
  let offer: ModuleOffer | null = null;
  /** The module waiting for "Remove" to be confirmed. */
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
    void run(async () => (offer = await api.moduleFetch(from.trim())));
  };

  const fetchFile = () =>
    run(async () => {
      const [path] = (await pickFilesOrFolders(false, 'Choose a module')) ?? [];
      if (path) offer = await api.moduleFetch(path);
    });

  const install = (o: ModuleOffer) =>
    run(async () => {
      await api.moduleInstall(o.token);
      offer = null;
      adding = false;
      from = '';
      await onChanged();
      onNotify('success', `${o.name} is installed.`);
    });

  const remove = (id: string) =>
    run(async () => {
      await api.moduleRemove(id);
      removing = null;
      await onChanged();
    });
</script>

{#snippet about(m: Module)}
  <details>
    <summary class="cell-sub">Details</summary>
    <dl>
      {#each facts(m, words) as [what, is] (what)}<dt>{what}</dt><dd>{is}</dd>{/each}
    </dl>
  </details>
{/snippet}

{#if $modules.length > 0 || canAdd}<h3 class="group-title">Modules</h3>{/if}
{#each shown as p (p.id)}
  <div class="group">
    <div class="cell">
      <span class="cell-main">
        <span class="cell-title">{removing === p.id ? `Remove ${p.name}?` : p.name}</span>
        <span class="cell-sub">
          {#if p.view.problem}<b>{p.view.problem}</b>{:else}{p.description}{/if}
        </span>
        {@render about(p)}
      </span>
      {#if removing === p.id}
        <button type="button" class="btn" onclick={() => (removing = null)}>Keep</button>
        <button type="button" class="btn danger" disabled={busy} onclick={() => remove(p.id)}>Remove</button>
      {:else if !p.built_in}
        <button type="button" class="btn plain" onclick={() => (removing = p.id)}>Remove</button>
      {/if}
    </div>
    <ModuleActions module={p.id} actions={p.view.actions.filter((a) => a.settings)} {onChanged} {onNotify} />
  </div>
{/each}

{#if parts.length > 0}
  <div class="group">
    <details class="parts">
      <summary class="cell tap">
        <span class="cell-main">
          <span class="cell-title">Built in</span>
          <span class="cell-sub">How this device finds and connects to others: {parts.filter((m) => m.on).length} of {parts.length} on</span>
        </span>
      </summary>
      {#each parts as m (m.id)}
        <div class="cell">
          <span class="cell-main">
            <span class="cell-title">{m.name}</span>
            <span class="cell-sub">{m.description}</span>
            {@render about(m)}
          </span>
          <span class="cell-sub">{m.on ? 'On' : 'Off'}</span>
        </div>
      {/each}
    </details>
  </div>
{/if}

{#if canAdd}
  <div class="group">
    {#if offer}
      <div class="offer">
        <b>{offer.name} {offer.version}</b>
        {#if offer.installed}<span class="muted">replaces {offer.installed}</span>{/if}
        {#if offer.description}<p>{offer.description}</p>{/if}
        <p class="muted from">{offer.from}</p>
        {#if offer.asks.length > 0}
          <p>{offer.installed ? 'This version also wants to:' : 'It wants to:'}</p>
          <ul>
            {#each offer.asks as ask (ask)}<li>{ask}</li>{/each}
          </ul>
        {:else}
          <p>{offer.installed ? 'It may do no more than before.' : 'It only gets the files you send with it, and saves what you receive.'}</p>
        {/if}
        <span class="buttons">
          <button type="button" class="btn" onclick={() => (offer = null)}>Cancel</button>
          <button type="button" class="btn primary" disabled={busy} onclick={() => offer && install(offer)}>
            {busy ? 'Installing…' : 'Install'}
          </button>
        </span>
      </div>
    {:else if adding}
      <form class="offer" onsubmit={fetchIt}>
        <label for="module-from">Where is it?</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="module-from" class="input" placeholder="GitHub project or link" autocomplete="off" spellcheck="false" autofocus bind:value={from} />
        <span class="buttons">
          <button type="button" class="btn" onclick={() => (adding = false)}>Cancel</button>
          <button type="button" class="btn" disabled={busy} onclick={fetchFile}>Choose a file</button>
          <button type="submit" class="btn primary" disabled={busy || !from.trim()}>{busy ? 'Getting it…' : 'Continue'}</button>
        </span>
      </form>
    {:else}
      <button type="button" class="cell tap" onclick={() => (adding = true)}>
        <span class="cell-main">
          <span class="cell-title">Add a module</span>
          <span class="cell-sub">Other ways to send and receive, made by others</span>
        </span>
      </button>
    {/if}
  </div>
{/if}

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

  .offer ul {
    margin: 4px 0 0;
    padding-left: 20px;
    font-size: 14px;
  }

  summary {
    cursor: pointer;
  }

  dl {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 4px 12px;
    margin: 6px 0 0;
    font-size: 13px;
  }

  dt {
    color: var(--text-2);
  }

  dd {
    margin: 0;
    overflow-wrap: anywhere;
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
