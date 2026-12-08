<script lang="ts">
  // Like a game launcher's downloads page: what FileShare moves over the
  // network and to and from disk, second by second.
  import { onDestroy, onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import ActivityChart from './ActivityChart.svelte';
  import { api } from '../lib/api';
  import type { ActivitySnapshot } from '../lib/types';

  export let onClose: () => void;

  let range = 60;
  let snap: ActivitySnapshot | null = null;
  let error = '';
  let timer: ReturnType<typeof setInterval> | null = null;

  async function refresh() {
    try {
      snap = await api.getActivity(range);
      error = '';
    } catch (e) {
      error = String(e).replace(/^Error: /, '');
    }
  }

  function setRange(r: number) {
    range = r;
    void refresh();
  }

  onMount(() => {
    void refresh();
    timer = setInterval(refresh, 1000);
  });
  onDestroy(() => timer && clearInterval(timer));
</script>

<Sheet title="Activity" {onClose}>
  <div class="bar">
    <p class="muted">What FileShare sends, receives, reads and writes on this device.</p>
    <div class="seg" role="group" aria-label="Time range">
      <button type="button" class:on={range === 60} onclick={() => setRange(60)}>1 min</button>
      <button type="button" class:on={range === 300} onclick={() => setRange(300)}>5 min</button>
    </div>
  </div>

  {#if error && !snap}
    <div class="notice bad" role="alert">Activity isn't available: {error}</div>
  {:else if snap}
    <ActivityChart
      title="Network"
      samples={snap.per_second}
      totals={snap.totals}
      series={[
        { key: 'net_in', label: 'Download', color: 'var(--accent)' },
        { key: 'net_out', label: 'Upload', color: 'var(--ok)' },
      ]}
    />
    <ActivityChart
      title="Disk"
      samples={snap.per_second}
      totals={snap.totals}
      series={[
        { key: 'disk_write', label: 'Write', color: 'var(--warn)' },
        { key: 'disk_read', label: 'Read', color: 'var(--read)' },
      ]}
    />
    <p class="muted small">
      Disk reads include hashing files before they're sent and checking received data after a restart. Totals count
      since FileShare started{snap.uptime_secs ? ` (${Math.round(snap.uptime_secs / 60)} min ago)` : ''}.
    </p>
  {:else}
    <p class="muted">Loading…</p>
  {/if}
</Sheet>

<style>
  .bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 12px;
  }

  .bar p {
    margin: 0;
  }

  .seg {
    display: inline-flex;
    background: var(--surface-2);
    border-radius: 999px;
    padding: 2px;
    flex-shrink: 0;
  }

  .seg button {
    border: 0;
    background: none;
    color: var(--text-2);
    font: inherit;
    font-size: 13px;
    padding: 4px 12px;
    border-radius: 999px;
    cursor: pointer;
  }

  .seg button.on {
    background: var(--surface);
    color: var(--text);
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.12);
  }

  :global(.sheet) .bar + :global(.chart),
  :global(.chart) + :global(.chart) {
    margin-top: 12px;
  }

  .small {
    font-size: 12px;
    margin-top: 12px;
  }

  .notice {
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--danger-soft);
    color: var(--danger);
  }

  :global(:root) {
    --read: #9b6bdf;
  }
</style>
