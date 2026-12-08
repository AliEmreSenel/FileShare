<script lang="ts">
  // The numbers behind a transfer, for people who want them: speed, time
  // left, which way the bytes travel, and which chunks are already across.
  import { onDestroy } from 'svelte';
  import { api, baseName } from '../lib/api';
  import { formatBytes, formatEta, formatSpeed } from '../lib/format';
  import type { ChunkMap, TransferSummary } from '../lib/types';

  export let t: TransferSummary;
  export let speed = 0;

  const KEY = 'fileshare.showDetails';
  let open = localStorage.getItem(KEY) === '1';
  function toggle() {
    open = !open;
    localStorage.setItem(KEY, open ? '1' : '0');
    if (open) void refresh();
  }

  let maps: ChunkMap[] = [];
  let timer: ReturnType<typeof setInterval> | null = null;
  async function refresh() {
    maps = await api.transferChunks(t.id).catch(() => maps);
  }
  $: active = t.status === 'Active';
  $: if (open && active && !timer) {
    void refresh();
    timer = setInterval(refresh, 1000);
  } else if ((!open || !active) && timer) {
    clearInterval(timer);
    timer = null;
    if (open) void refresh();
  }
  onDestroy(() => timer && clearInterval(timer));

  $: pct = t.bytes_total > 0 ? (t.bytes_done / t.bytes_total) * 100 : t.status === 'Completed' ? 100 : 0;
  $: left = speed > 0 ? (t.bytes_total - t.bytes_done) / speed : null;
  $: elapsed = Math.max(0, Date.now() / 1000 - t.created_at);
  $: byIndex = new Map(maps.map((m) => [m.index, m]));
  $: shown = t.files.filter((f) => f.accepted);

  const fmtPct = (n: number) => (n >= 99.95 || n === 0 ? n.toFixed(0) : n.toFixed(1));
</script>

<div class="summary">
  <div class="big">
    <span class="pct">{fmtPct(pct)}%</span>
    <span class="muted">{formatBytes(t.bytes_done)} of {formatBytes(t.bytes_total)}</span>
  </div>
  <span class="bar"><span style="width:{Math.min(100, pct)}%"></span></span>
  {#if active}
    <div class="stats">
      <span><b>{formatSpeed(speed)}</b> speed</span>
      <span><b>{formatEta(left)}</b> left</span>
      <span><b>{formatEta(elapsed)}</b> so far</span>
    </div>
  {/if}
</div>

<button type="button" class="toggle" onclick={toggle} aria-expanded={open}>
  {open ? 'Hide details' : 'Show details'}
</button>

{#if open}
  <h3 class="group-title">Route</h3>
  <div class="group">
    {#if t.paths.length === 0}
      <div class="cell"><span class="cell-main"><span class="cell-sub">
        {active ? 'Not connected right now. It reconnects on its own.' : 'Not connected'}
      </span></span></div>
    {/if}
    {#each t.paths as p}
      <div class="cell">
        <span class="cell-main">
          <span class="cell-title">{p.relayed ? 'Through a relay' : 'Direct'} · {p.transport}</span>
          <span class="cell-sub mono">{p.remote}</span>
        </span>
      </div>
    {/each}
  </div>
  <p class="note">
    End-to-end encrypted. {t.paths.some((p) => p.relayed) ? 'The relay passes on bytes it cannot read.' : ''}
  </p>

  <h3 class="group-title">Chunks</h3>
  <div class="group maps">
    {#each shown as f (f.index)}
      {@const m = byIndex.get(f.index)}
      <div class="map-row">
        <div class="map-head">
          <span class="name">{baseName(f.path)}</span>
          <span class="muted">
            {#if f.failed}couldn't be sent{:else}{formatBytes(f.bytes_done)} / {formatBytes(f.size)}{/if}
            {#if m && m.chunks > 0}· {m.chunks} {m.chunks === 1 ? 'chunk' : 'chunks'}{/if}
          </span>
        </div>
        {#if m && m.cells.length > 0}
          <div class="cells" class:failed={!!f.failed} title="Each square is {m.chunks > m.cells.length ? `about ${Math.ceil(m.chunks / m.cells.length)} chunks` : 'one chunk'}">
            {#each m.cells as c}<span style="--v:{c / 255}"></span>{/each}
          </div>
        {/if}
      </div>
    {/each}
  </div>
  <p class="note mono">Transfer {t.id}</p>
{/if}

<style>
  .summary {
    margin: 12px 0 4px;
  }

  .big {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
  }

  .pct {
    font-size: 28px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }

  .bar {
    display: block;
    height: 6px;
    margin: 8px 0;
    border-radius: 99px;
    background: var(--surface-2);
    overflow: hidden;
  }

  .bar span {
    display: block;
    height: 100%;
    background: var(--accent);
    transition: width 0.3s;
  }

  .stats {
    display: flex;
    gap: 16px;
    flex-wrap: wrap;
    font-size: 13px;
    color: var(--text-2);
    font-variant-numeric: tabular-nums;
  }

  .stats b {
    color: var(--text);
  }

  .toggle {
    display: block;
    margin: 6px 0 0 auto;
    background: none;
    border: 0;
    color: var(--accent);
    font: inherit;
    font-size: 14px;
    padding: 6px 2px;
    cursor: pointer;
  }

  .note {
    margin: 6px 4px 0;
    font-size: 12px;
    color: var(--text-3);
    word-break: break-all;
  }

  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }

  .maps {
    padding: 10px 14px;
  }

  .map-row + .map-row {
    margin-top: 12px;
  }

  .map-head {
    display: flex;
    justify-content: space-between;
    gap: 8px;
    font-size: 13px;
    margin-bottom: 6px;
  }

  .name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .cells {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(9px, 1fr));
    gap: 2px;
  }

  .cells span {
    aspect-ratio: 1;
    border-radius: 2px;
    background: color-mix(in srgb, var(--accent) calc(var(--v) * 100%), var(--surface-2));
  }

  .cells.failed span {
    background: color-mix(in srgb, var(--danger) 35%, var(--surface-2));
  }
</style>
