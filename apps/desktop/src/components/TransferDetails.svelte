<script lang="ts">
  // The numbers behind a transfer, for people who want them: speed, time
  // left, which way the bytes travel, what compression and dedup saved, and
  // a torrent-style bar of the whole transfer (every file end to end, at
  // its real size) showing which chunks are verified, on their way, sent
  // but unconfirmed, copied from identical ones, or lost with a failed file.
  import { onDestroy } from 'svelte';
  import { api, baseName } from '../lib/api';
  import { formatBytes, formatEta, formatLimit, formatSpeed, hashingText, LIMIT_PRESETS, transportName } from '../lib/format';
  import type { TransferMap, TransferSummary } from '../lib/types';

  export let t: TransferSummary;
  export let speed = 0;

  const KEY = 'fileshare.showDetails';
  let open = localStorage.getItem(KEY) === '1';
  function toggle() {
    open = !open;
    localStorage.setItem(KEY, open ? '1' : '0');
    if (open) void refresh();
  }

  let map: TransferMap | null = null;
  let timer: ReturnType<typeof setInterval> | null = null;
  // One at a time: the next is asked for once the last one came.
  let asked = false;
  async function refresh() {
    if (asked) return;
    asked = true;
    map = (await api.transferMap(t.id).catch(() => map)) ?? map;
    asked = false;
  }
  $: active = t.status === 'Active';
  $: if (open && active && !timer) {
    void refresh();
    timer = setInterval(refresh, 700);
  } else if ((!open || !active) && timer) {
    clearInterval(timer);
    timer = null;
    if (open) void refresh();
  }
  onDestroy(() => timer && clearInterval(timer));

  $: pct = t.bytes_total > 0 ? (t.bytes_done / t.bytes_total) * 100 : t.status === 'Completed' ? 100 : 0;
  $: left = speed > 0 ? (t.bytes_total - t.bytes_done) / speed : null;
  const fmtPct = (n: number) => (n >= 99.95 || n === 0 ? n.toFixed(0) : n.toFixed(1));

  const IN_FLIGHT = 1;
  const SENT = 2;
  const DEDUP = 4;
  const FAILED = 8;

  type Kind = 'done' | 'part' | 'flight' | 'sent' | 'dedup' | 'failed' | 'missing';
  function kind(done: number, flags: number): Kind {
    if (flags & FAILED) return 'failed';
    if (done === 255) return flags & DEDUP ? 'dedup' : 'done';
    if (flags & IN_FLIGHT) return 'flight';
    if (flags & SENT) return 'sent';
    return done > 0 ? 'part' : 'missing';
  }
  const LABELS: Record<Kind, string> = {
    done: 'Verified',
    part: 'Partly verified',
    flight: 'On its way',
    sent: 'Sent, waiting for confirmation',
    dedup: 'Copied from an identical chunk',
    failed: "Couldn't be sent",
    missing: 'Not yet',
  };

  $: cells = map ? map.done.map((d, i) => ({ kind: kind(d, map!.flags[i] ?? 0), d })) : [];
  $: present = new Set(cells.map((c) => c.kind));
  $: names = new Map(t.files.map((f) => [f.index, baseName(f.path)]));

  function cellTitle(i: number): string {
    if (!map || map.total_bytes === 0) return '';
    const at = ((i + 0.5) / map.done.length) * map.total_bytes;
    const span = map.files.find((s) => at >= s.offset && at < s.offset + s.size) ?? map.files[map.files.length - 1];
    return `${names.get(span?.index ?? -1) ?? ''} · ${LABELS[cells[i].kind]}`;
  }

  $: saved = map && map.raw_bytes > 0 && map.wire_bytes < map.raw_bytes ? 1 - map.wire_bytes / map.raw_bytes : 0;

  // Controls for a transfer that isn't over yet.
  // (A send still being prepared has none yet.)
  $: open_ = (t.status === 'Active' || t.status === 'Offered') && !t.preparing;
  $: limits = [...new Set([...LIMIT_PRESETS, ...(t.rate_limit ? [t.rate_limit] : [])])].sort((a, b) => a - b);
  let problem = '';
  /** How often something couldn't be changed: the choice starts over then, as it
   * stays as it was made otherwise. */
  let refused = 0;
  async function run(f: () => Promise<void>) {
    problem = '';
    try {
      await f();
    } catch (e) {
      refused++;
      problem = String(e);
    }
  }
  const setLimit = (v: string) => run(() => api.setTransferLimit(t.id, v ? Number(v) : null));
  const allowMetered = (allow: boolean) => run(() => api.allowMetered(t.id, allow));
</script>

{#if t.paused_reason}
  <div class="notice bad" role="alert">
    <span><b>Paused.</b> {t.paused_reason}</span>
    <button type="button" class="btn plain" onclick={() => run(() => api.resumeTransfer(t.id))}>Resume</button>
  </div>
{:else if t.preparing && t.paused_local}
  <div class="notice" role="status">
    <span><b>Paused.</b> Nothing was sent yet.</span>
    <button type="button" class="btn plain" onclick={() => run(() => api.resumeTransfer(t.id))}>Resume</button>
  </div>
{:else if t.preparing}
  <div class="notice quiet" role="status">
    <span><b>Preparing.</b> Reading and hashing the files so the other side can verify every piece: {hashingText(t.preparing)}. The offer goes out when this is done.</span>
  </div>
{/if}
{#if open_}
  {#if t.waiting_for_unmetered && !t.paused_local}
    <div class="notice" role="status">
      <span><b>Waiting for Wi-Fi.</b> You're on mobile data or a metered network, so this transfer waits until you aren't.</span>
      <button type="button" class="btn plain" onclick={() => allowMetered(true)}>Use mobile data</button>
    </div>
  {:else if t.allow_metered}
    <div class="notice quiet">
      <span>Allowed to use mobile data.</span>
      <button type="button" class="btn plain" onclick={() => allowMetered(false)}>Wait for Wi-Fi</button>
    </div>
  {/if}
  {#if t.checking}
    <div class="notice quiet" role="status">
      Checking the parts saved before FileShare closed{t.checking_progress ? `: ${hashingText(t.checking_progress)}` : '…'}
    </div>
  {/if}
{/if}
{#if problem}<div class="notice bad" role="alert">{problem}</div>{/if}

<div class="summary">
  <div class="big">
    <span class="pct">{fmtPct(pct)}%</span>
    <span class="muted">{formatBytes(t.bytes_done)} of {formatBytes(t.bytes_total)}</span>
  </div>
  <span class="bar"><span style="width:{Math.min(100, pct)}%"></span></span>
  {#if active && t.paths.length > 0}
    <div class="stats">
      <span><b>{formatSpeed(speed)}</b> speed</span>
      <span><b>{formatEta(left)}</b> left</span>
    </div>
  {/if}
</div>

{#if open_}
  <label class="limit">
    <span>Speed limit</span>
    {#key refused}
      <select value={t.rate_limit ? String(t.rate_limit) : ''} onchange={(e) => setLimit((e.currentTarget as HTMLSelectElement).value)}>
        <option value="">No limit</option>
        {#each limits as l}<option value={String(l)}>{formatLimit(l)}</option>{/each}
      </select>
    {/key}
  </label>
{/if}

<button type="button" class="toggle" onclick={toggle} aria-expanded={open}>
  {open ? 'Hide details' : 'Show details'}
</button>

{#if open}
  {#if map && cells.length > 0}
    <h3 class="group-title">
      {map.chunks.toLocaleString()} {map.chunks === 1 ? 'chunk' : 'chunks'}
      {#if map.files.length > 1}across {map.files.length.toLocaleString()} files{t.parts ? " it's at" : ''}{/if}
    </h3>
    <div class="group pieces">
      <div class="cells" role="img" aria-label="Chunk map: {fmtPct(pct)}% verified">
        {#each cells as c, i}
          <span class={c.kind} style="--v:{c.d / 255}" title={cellTitle(i)}></span>
        {/each}
      </div>
      <div class="legend">
        {#each ['done', 'part', 'flight', 'sent', 'dedup', 'failed', 'missing'] as k}
          {#if present.has(k as Kind)}
            <span><i class={k}></i>{LABELS[k as Kind]}</span>
          {/if}
        {/each}
      </div>
    </div>
    {#if saved > 0.01 || map.dedup_bytes > 0}
      <p class="note">
        {#if saved > 0.01}
          Compression: {formatBytes(map.raw_bytes)} sent as {formatBytes(map.wire_bytes)} ({Math.round(saved * 100)}% less).
        {/if}
        {#if map.dedup_bytes > 0}
          {formatBytes(map.dedup_bytes)} copied from identical chunks instead of sent again.
        {/if}
      </p>
    {/if}
  {/if}

  <h3 class="group-title">Route</h3>
  <div class="group">
    {#if t.paths.length === 0}
      <div class="cell"><span class="cell-main"><span class="cell-sub">
        {active ? 'Not connected right now. It reconnects on its own.' : 'Not connected'}
      </span></span></div>
    {/if}
    {#if t.shared && t.shared.others > 0}
      <div class="cell">
        <span class="cell-main">
          <span class="cell-title">Others in the group · {t.shared.here} of {t.shared.others} connected</span>
          {#if map}<span class="cell-sub">{formatBytes(map.from_others)} came from them, {formatBytes(map.to_others)} went to them</span>{/if}
        </span>
      </div>
    {/if}
    {#each t.paths as p}
      <div class="cell">
        <span class="cell-main">
          <span class="cell-title">{p.relayed ? 'Through a relay' : 'Direct'} · {transportName(p.transport)}</span>
          <span class="cell-sub mono">{p.remote}{p.via ? ` via ${p.via}` : ''}</span>
        </span>
      </div>
    {/each}
  </div>
  <p class="note">
    End-to-end encrypted.
    {t.paths.some((p) => p.relayed) ? 'The relay passes on bytes it cannot read.' : ''}
    Every chunk is checked against the sender's signed list before it is kept.
  </p>
  <p class="note mono">Transfer {t.id}</p>
{/if}

<style>
  .notice {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin: 10px 0 0;
    padding: 10px 12px;
    border-radius: 10px;
    background: color-mix(in srgb, #e8a33d 18%, var(--surface));
    font-size: 14px;
  }

  .notice.bad {
    background: color-mix(in srgb, var(--danger) 14%, var(--surface));
    display: block;
  }

  .notice.quiet {
    background: var(--surface-2);
    color: var(--text-2);
  }

  .limit {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin: 8px 0 0;
    font-size: 14px;
    color: var(--text-2);
  }

  .limit select {
    font: inherit;
    padding: 4px 6px;
    border-radius: 8px;
    border: 1px solid var(--border, var(--surface-2));
    background: var(--surface);
    color: var(--text);
  }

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
    word-break: break-word;
  }

  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    word-break: break-all;
  }

  .pieces {
    padding: 12px 14px;
  }

  .cells {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(8px, 1fr));
    gap: 2px;
  }

  .cells span,
  .legend i {
    aspect-ratio: 1;
    border-radius: 2px;
    background: var(--surface-2);
  }

  .done {
    background: var(--accent) !important;
  }

  .part {
    background: color-mix(in srgb, var(--accent) calc(var(--v, 0.5) * 100%), var(--surface-2)) !important;
  }

  .flight {
    background: color-mix(in srgb, #e8a33d 75%, var(--surface-2)) !important;
    animation: pulse 1s ease-in-out infinite alternate;
  }

  .sent {
    background: color-mix(in srgb, var(--accent) 35%, var(--surface-2)) !important;
  }

  .dedup {
    background: var(--ok) !important;
  }

  .failed {
    background: color-mix(in srgb, var(--danger) 70%, var(--surface-2)) !important;
  }

  @keyframes pulse {
    to {
      opacity: 0.45;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .flight {
      animation: none;
    }
  }

  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 14px;
    margin-top: 10px;
    font-size: 12px;
    color: var(--text-2);
  }

  .legend span {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .legend i {
    display: inline-block;
    width: 10px;
  }
</style>
