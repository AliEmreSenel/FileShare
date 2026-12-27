<script lang="ts">
  // What's in a transfer, folder by folder: to choose from while it's an offer,
  // and later to say what comes first. Only what's looked at is asked for, so it
  // makes no difference how many there are.
  import { tick } from 'svelte';
  import Icon from './Icon.svelte';
  import { api, isMobile, isWeb } from '../lib/api';
  import { files, formatBytes } from '../lib/format';
  import { again } from '../lib/live';
  import { count, including, without } from '../lib/ranges';
  import type { FilePriority, Item, Ranges, TransferSummary } from '../lib/types';
  import { isForeign } from '../lib/via';

  export let t: TransferSummary;
  /** The files that aren't wanted, while that's asked, and which bytes that is. */
  export let left: Ranges = [];
  export let leftBytes: Ranges = [];

  type Range = Ranges[number];
  type Folder = { path: string; name: string; files: Range; bytes: Range };
  type Shown = Item & { bytes: Range };

  const STEP = 200;
  let most = STEP;
  /** Those that lead to what's shown, which is the last. */
  let trail: Folder[] = [{ path: '', name: 'All files', files: [0, t.counts.files], bytes: [0, t.bytes_total] }];
  let items: Shown[] | null = null;
  let more = false;
  let problem = '';
  let list: HTMLElement;

  const rangeOf = (i: Item): Range => [i.from, i.from + i.files];

  async function look() {
    const [here, asked] = [trail, most];
    const { path, bytes } = here[here.length - 1];
    try {
      const all = await api.browse(t.id, path, 0, asked + 1);
      if (here !== trail || asked !== most) return;
      let at = bytes[0];
      items = all.slice(0, asked).map((i) => ({ ...i, bytes: [at, (at += i.size)] }));
      more = all.length > asked;
    } catch (e) {
      if (!items) problem = `Couldn't list the files: ${String(e)}`;
    }
  }

  async function open(to: Folder[]) {
    [trail, most, items] = [to, STEP, null];
    await look();
  }
  async function go(to: Folder[]) {
    await open(to);
    // What was pressed is gone.
    await tick();
    list?.focus();
  }
  const inside = (i: Shown): Folder => {
    const { path } = trail[trail.length - 1];
    return { path: path ? `${path}/${i.name}` : i.name, name: i.name, files: rangeOf(i), bytes: i.bytes };
  };

  /** If one folder is all there is, it's about what's in it. */
  async function start() {
    await look();
    while (items?.length === 1 && !items[0].file) await open([...trail, inside(items[0])]);
  }
  const started = start();
  // Which are there by now. With many it takes a while to tell, and small ones
  // come hundreds at a time: ten times as long nothing.
  const follow = again(async () => {
    const began = performance.now();
    await look();
    await new Promise((done) => setTimeout(done, Math.max(300, (performance.now() - began) * 10)));
  });
  $: now = [t.bytes_done, t.counts.done, t.counts.without, t.status.state, t.waits?.length].join();
  $: void (now, started.then(follow));

  $: foreign = isForeign(t);
  $: active = t.status.state === 'active';
  // What comes some other way comes whole.
  $: canChoose = t.status.state === 'awaiting_decision' && t.counts.files > 1 && !foreign;
  $: canOrder = active && t.role === 'Receiver' && !foreign && (trail.length > 1 || (items ?? []).length > 1);
  $: here = trail[trail.length - 1];

  /** Of these, how many aren't wanted. */
  const out = (of: Range, left: Ranges) => count(left, of);
  function choose(of: Pick<Folder, 'files' | 'bytes'>, wanted: boolean) {
    const change = wanted ? without : including;
    left = change(left, of.files);
    leftBytes = change(leftBytes, of.bytes);
  }

  const done = (i: Item) => (i.file ? i.file.complete || !!i.file.failed : i.size > 0 && i.bytes_done >= i.size);
  /** How often it couldn't be changed: the choices start over then, as they stay
   * as they were made otherwise. */
  let refused = 0;
  async function order(i: Item, p: FilePriority) {
    problem = '';
    try {
      await api.setFilePriority(t.id, [rangeOf(i)], p);
      await look();
    } catch (e) {
      refused++;
      problem = String(e);
    }
  }

  // Received files: open them, or show them in the file manager. A browser
  // saves them once more, in case it didn't.
  $: canOpen = (isWeb || !isMobile) && t.role === 'Receiver';
  $: first = t.files.find((f) => f.complete && f.destination)?.destination ?? null;
  async function openFile(path: string, reveal = false) {
    problem = '';
    try {
      await (reveal ? api.revealPath(t.id, path) : api.openPath(t.id, path));
    } catch (e) {
      problem = String(e);
    }
  }

  function about(i: Item): string {
    if (i.file) return i.file.failed ?? i.file.waits ?? (i.priority === 'skip' && !canOrder ? 'Skipped' : '');
    return `${files(i.files)}${i.missing ? `, ${i.missing.toLocaleString()} can't be had` : ''}`;
  }
</script>

{#snippet what(i: Shown)}
  <Icon name={i.file ? 'file' : 'folder'} size={18} />
  <span class="cell-main">
    <span class="cell-title">{i.name}</span>
    {#if about(i)}<span class="cell-sub" class:bad={!!i.missing}>{about(i)}</span>{/if}
    {#if active && i.bytes_done > 0 && i.bytes_done < i.size}
      <span class="fbar"><span style="width:{(i.bytes_done / i.size) * 100}%"></span></span>
    {/if}
  </span>
  <span class="muted size">{formatBytes(i.size)}</span>
{/snippet}

{#snippet check(of: Pick<Folder, 'name' | 'files' | 'bytes'>)}
  {@const no = out(of.files, left)}
  <input
    type="checkbox"
    aria-label={of.name}
    checked={no === 0}
    indeterminate={no > 0 && no < of.files[1] - of.files[0]}
    onchange={(e) => choose(of, e.currentTarget.checked)}
  />
{/snippet}

<div class="group">
  {#if trail.length > 1 || canChoose}
    <div class="cell head">
      {#if trail.length > 1}
        <button type="button" class="into" aria-label="Back" onclick={() => go(trail.slice(0, -1))}>
          <Icon name="back" size={18} />
          <span class="cell-main"><span class="cell-title">{here.name}</span></span>
        </button>
      {:else}
        <span class="cell-main">{here.name}</span>
      {/if}
      {#if canChoose}{@render check(here)}{/if}
    </div>
  {/if}
  {#key here}
    <div class="files" tabindex="-1" aria-label={here.name} role="group" bind:this={list}>
      {#each items ?? [] as i (i.from)}
        {#if canChoose && i.file}
          <label class="cell">
            {@render what(i)}
            {@render check({ ...i, files: rangeOf(i) })}
          </label>
        {:else}
          <div class="cell">
            {#if i.file}
              {@render what(i)}
            {:else}
              <button type="button" class="into" onclick={() => go([...trail, inside(i)])}>
                {@render what(i)}
                <Icon name="chevron" size={16} />
              </button>
            {/if}
            {#if canChoose}
              {@render check({ ...i, files: rangeOf(i) })}
            {:else if canOrder && !done(i)}
              {#key refused}
                <select
                  aria-label="When to receive {i.name}"
                  value={i.priority ?? ''}
                  onchange={(e) => order(i, (e.currentTarget as HTMLSelectElement).value as FilePriority)}
                >
                  <option value="" hidden>Mixed</option>
                  <option value="high">First</option>
                  <option value="normal">Normal</option>
                  <option value="low">Last</option>
                  <option value="skip">Skip</option>
                </select>
              {/key}
            {:else if i.file?.failed}
              <Icon name="alert" size={18} />
            {:else if canOpen && i.file?.complete && i.file.destination}
              <button type="button" class="btn plain open" onclick={() => openFile(i.file!.destination!)}>{isWeb ? 'Save' : 'Open'}</button>
            {:else if done(i)}
              <Icon name="check" size={18} />
            {/if}
          </div>
        {/if}
      {/each}
      {#if more}
        <button type="button" class="cell more" onclick={() => ((most *= 4), look())}>Show more</button>
      {/if}
    </div>
  {/key}
</div>
{#if canOpen && !isWeb && first}
  <button type="button" class="btn plain reveal" onclick={() => openFile(first!, true)}>
    <Icon name="folder" size={16} /> Show in folder
  </button>
{/if}
{#if problem}<p class="hint bad">{problem}</p>{/if}
{#if canOrder}
  <p class="hint">What's marked First comes before the rest, so you can open it sooner. Skipped files don't come.</p>
{/if}

<style>
  .files {
    max-height: 46vh;
    overflow-y: auto;
    outline: none;
  }

  .head {
    border-bottom: 1px solid var(--line);
    font-weight: 600;
  }

  .into {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: inherit;
    padding: 0;
    border: 0;
    background: none;
    font: inherit;
    color: inherit;
    text-align: left;
    cursor: pointer;
  }

  .open {
    min-height: 30px;
    padding: 0 8px;
  }

  .reveal {
    margin: 6px 0 0;
    gap: 6px;
  }

  .size {
    font-size: 13px;
  }

  select {
    font: inherit;
    font-size: 13px;
    padding: 3px 4px;
    border-radius: 6px;
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--text);
  }

  .hint {
    margin: 6px 4px 0;
    font-size: 12px;
    color: var(--text-3);
  }

  .bad {
    color: var(--danger);
  }

  .fbar {
    display: block;
    height: 3px;
    margin-top: 5px;
    border-radius: 99px;
    background: var(--surface-2);
    overflow: hidden;
  }

  .fbar span {
    display: block;
    height: 100%;
    background: var(--accent);
  }

  input[type='checkbox'] {
    width: 20px;
    height: 20px;
    accent-color: var(--accent);
  }
</style>
