<script lang="ts">
  import ModuleActions from './ModuleActions.svelte';
  import { onMount } from 'svelte';
  import { api, canPickFolder, pickDestinationFolder, pickFilesOrFolders } from '../lib/api';
  import type { Module, ModuleOffer, ModuleOffered, ModuleWords } from '../lib/types';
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
      ['Allowed', m.trusted ? 'Everything' : say('needs', m.needs) || (m.built_in ? '' : 'Only the files you send with it')],
      ['Works with', m.uses.map((u) => u.id).join(', ')],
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
  /** The one waiting for "Trust fully" to be confirmed. */
  let trusting: string | null = null;

  const changes = (m: Module) => m.capabilities.some((c) => ['prepare', 'finish', 'pack'].includes(c));

  /** How often something couldn't be changed: a switch starts over then, as it
   * stays as it was clicked otherwise. */
  let refused = 0;
  async function run(what: () => Promise<unknown>) {
    busy = true;
    try {
      await what();
    } catch (e) {
      refused++;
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
      const { removed } = await api.moduleRemove(id);
      removing = null;
      await onChanged();
      if (!removed) onNotify('info', 'Its helper goes first. Your computer asks for your password.');
    });

  const choose = (m: Module, what: { trusted?: boolean; folders?: string[]; always?: boolean }) =>
    run(async () => {
      await api.moduleChoose(m.id, what);
      trusting = null;
      await onChanged();
    });

  const addFolder = (m: Module) =>
    run(async () => {
      const folder = await pickDestinationFolder();
      if (!folder) return;
      await api.moduleChoose(m.id, { folders: [...new Set([...(m.folders ?? []), folder])] });
      await onChanged();
    });

  const setHelper = (m: Module, on: boolean) =>
    run(async () => {
      await api.moduleHelper(m.id, on);
      await onChanged();
    });

  const lookAtNewer = (m: Module) => run(async () => (offer = await api.moduleFetch(m.from ?? '')));
</script>

{#snippet about(m: Module)}
  <details>
    <summary class="cell-sub">Details</summary>
    <dl>
      {#each facts(m, words) as [what, is] (what)}<dt>{what}</dt><dd>{is}</dd>{/each}
    </dl>
  </details>
{/snippet}

{#snippet asks(o: ModuleOffered)}
  <b>{o.name} {o.version}</b>
  {#if o.installed}<span class="muted">replaces {o.installed}</span>{/if}
  {#if o.description}<p>{o.description}</p>{/if}
  <p class="muted from">{o.from}</p>
  {#if o.asks.length > 0}
    <p>{o.installed ? 'This version also wants to:' : 'It wants to:'}</p>
    <ul>
      {#each o.asks as ask (ask)}<li>{ask}</li>{/each}
    </ul>
  {:else}
    <p>{o.installed ? 'It may do no more than before.' : 'It wants nothing but what it’s used with.'}</p>
  {/if}
  {#if o.service?.says}
    <p><b>Its helper runs outside FileShare, as administrator.</b> It’s set up only when you say so. {o.service.says}</p>
  {/if}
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
    {#if p.newer}
      <button type="button" class="cell tap" disabled={busy} onclick={() => lookAtNewer(p)}>
        <span class="cell-main">
          <span class="cell-title">Version {p.newer}</span>
          <span class="cell-sub">It wants to do more than this one. See what.</span>
        </span>
      </button>
    {/if}
    {#if p.always !== undefined && changes(p)}
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">Use it for everything</span>
          <span class="cell-sub">When off, you pick it when you send.</span>
        </span>
        <span class="switch">
          {#key refused}
            <input type="checkbox" checked={p.always} disabled={busy} onchange={(e) => choose(p, { always: e.currentTarget.checked })} />
          {/key}
          <span></span>
        </span>
      </label>
    {/if}
    {#if p.needs.includes('folders')}
      {#each p.folders ?? [] as folder (folder)}
        <div class="cell">
          <span class="cell-main"><span class="cell-title from">{folder}</span></span>
          <button type="button" class="btn plain" disabled={busy} aria-label="Take {folder} away from {p.name}" onclick={() => choose(p, { folders: p.folders?.filter((f) => f !== folder) })}>Remove</button>
        </div>
      {/each}
      {#if canPickFolder}
        <button type="button" class="cell tap" disabled={busy} onclick={() => addFolder(p)}>
          <span class="cell-main">
            <span class="cell-title">Choose a folder</span>
            <span class="cell-sub">It can see and change what’s in it.</span>
          </span>
        </button>
      {/if}
    {/if}
    {#if p.trusted !== undefined && !p.built_in}
      {#if trusting === p.id}
        <div class="offer line">
          <b>Trust {p.name} fully?</b>
          <p>It can then see and change all your files, run programs and use your network. So can newer versions of it, without asking you.</p>
          <span class="buttons">
            <button type="button" class="btn" onclick={() => (trusting = null)}>Cancel</button>
            <button type="button" class="btn danger" disabled={busy} onclick={() => choose(p, { trusted: true })}>Trust</button>
          </span>
        </div>
      {:else}
        <label class="cell">
          <span class="cell-main">
            <span class="cell-title">Trust fully</span>
            <span class="cell-sub">{p.trusted ? 'It may do anything you can on this device.' : 'It may do only what it asked for.'}</span>
          </span>
          <span class="switch">
            {#key refused}
              <input type="checkbox" checked={p.trusted} disabled={busy} onchange={(e) => {
                if (!e.currentTarget.checked) return choose(p, { trusted: false });
                e.currentTarget.checked = false;
                trusting = p.id;
              }} />
            {/key}
            <span></span>
          </span>
        </label>
      {/if}
    {/if}
  </div>
  {#if p.helper}
    <div class="group offer helper">
      <b>{p.name}’s helper</b>
      <span class="muted">{p.helper.installed ? 'set up' : 'not set up'}</span>
      <p><b>It runs outside FileShare, as administrator.</b> {p.helper.says}</p>
      <p class="muted from">Set up and removed by {p.helper.script}</p>
      {#if p.helper.busy}
        <p>Your computer asks for your password.</p>
      {:else if p.helper.note}
        <p><b>{p.helper.note}</b></p>
      {/if}
      <span class="buttons">
        {#if p.helper.installed}
          <button type="button" class="btn" disabled={busy || p.helper.busy} onclick={() => setHelper(p, false)}>Remove helper</button>
        {/if}
        <button type="button" class="btn" disabled={busy || p.helper.busy} onclick={() => setHelper(p, true)}>
          {p.helper.installed ? 'Set up again' : 'Set up helper'}
        </button>
      </span>
    </div>
  {/if}
{/each}

{#if parts.length > 0}
  <div class="group">
    <details class="parts">
      <summary class="cell tap">
        <span class="cell-main">
          <span class="cell-title">Built in</span>
          <span class="cell-sub">What FileShare does by itself: {parts.filter((m) => m.on).length} of {parts.length} on</span>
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
        {@render asks(offer)}
        {#each offer.with as other (other.id)}
          <p class="with">It needs this one too:</p>
          {@render asks(other)}
        {/each}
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
  .cell-sub {
    white-space: normal;
  }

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

  .offer .with {
    margin-top: 16px;
    color: var(--text-2);
  }

  .helper {
    border: 1px solid var(--warn);
  }

  .offer.line {
    border-top: 1px solid var(--line);
  }

  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 12px;
  }
</style>
