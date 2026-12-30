<script lang="ts">
  // One chart of the activity monitor: two series per second (filled for
  // the first, a line for the second), a rounded scale, and the values
  // under the pointer.
  import { chartPaths, niceMax, stats, type Series } from '../lib/activity';
  import { formatBytes, formatSpeed } from '../lib/format';
  import type { ActivitySample } from '../lib/types';

  export let title: string;
  export let samples: ActivitySample[];
  export let totals: ActivitySample;
  export let series: { key: Series; label: string; color: string }[];

  const W = 300;
  const H = 100;

  $: top = niceMax(Math.max(0, ...samples.flatMap((s) => series.map((x) => s[x.key]))));
  $: paths = series.map((x) => chartPaths(samples.map((s) => s[x.key]), W, H, top));
  $: numbers = series.map((x) => stats(samples, x.key));

  let hover: number | null = null;
  function onMove(e: PointerEvent) {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    if (samples.length < 2 || r.width === 0) return;
    const f = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    hover = Math.round(f * (samples.length - 1));
  }
  $: hoverAgo = hover === null ? 0 : samples.length - 1 - hover;
</script>

<section class="chart">
  <header>
    <h3>{title}</h3>
    <div class="legend">
      {#each series as x, i}
        <span class="key">
          <i style="background:{x.color}"></i>{x.label}
          <b>{formatSpeed(hover === null ? numbers[i].now : samples[hover]?.[x.key] ?? 0)}</b>
        </span>
      {/each}
    </div>
  </header>

  <div
    class="plot"
    role="img"
    aria-label="{title} over the last {samples.length} seconds"
    onpointermove={onMove}
    onpointerleave={() => (hover = null)}
  >
    <span class="scale top">{formatBytes(top)}/s</span>
    <span class="scale mid">{formatBytes(top / 2)}/s</span>
    <svg viewBox="0 0 {W} {H}" preserveAspectRatio="none">
      <line class="grid" x1="0" x2={W} y1={H / 2} y2={H / 2} />
      {#each paths as p, i}
        {#if i === 0}
          <path d={p.area} fill={series[i].color} fill-opacity="0.22" stroke="none" />
        {/if}
        <path d={p.line} fill="none" stroke={series[i].color} stroke-width="1.6" vector-effect="non-scaling-stroke" />
      {/each}
      {#if hover !== null && samples.length > 1}
        <line class="cursor" x1={(hover / (samples.length - 1)) * W} x2={(hover / (samples.length - 1)) * W} y1="0" y2={H} />
      {/if}
    </svg>
    {#if hover !== null}
      <span class="when">{hoverAgo === 0 ? 'now' : `${hoverAgo}s ago`}</span>
    {/if}
  </div>
  <div class="axis"><span>{samples.length}s ago</span><span>now</span></div>

  <table>
    <thead>
      <tr><th></th><th>Now</th><th>Average</th><th>Peak</th><th>Total</th></tr>
    </thead>
    <tbody>
      {#each series as x, i}
        <tr>
          <th><i style="background:{x.color}"></i>{x.label}</th>
          <td>{formatSpeed(numbers[i].now)}</td>
          <td>{formatSpeed(numbers[i].avg)}</td>
          <td>{formatSpeed(numbers[i].peak)}</td>
          <td>{formatBytes(totals[x.key])}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</section>

<style>
  .chart {
    background: var(--surface);
    border-radius: var(--radius);
    padding: 12px 14px 10px;
  }

  header {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 8px;
  }

  h3 {
    margin: 0;
    font-size: 15px;
  }

  .legend {
    display: flex;
    gap: 14px;
    font-size: 13px;
    color: var(--text-2);
  }

  .key b {
    color: var(--text);
    font-weight: 600;
    margin-left: 6px;
    font-variant-numeric: tabular-nums;
  }

  i {
    display: inline-block;
    width: 9px;
    height: 9px;
    border-radius: 3px;
    margin-right: 6px;
  }

  .plot {
    position: relative;
    height: 120px;
    border-bottom: 1px solid var(--line);
    touch-action: pan-y;
  }

  svg {
    width: 100%;
    height: 100%;
    display: block;
  }

  .grid {
    stroke: var(--line);
    stroke-dasharray: 3 3;
    vector-effect: non-scaling-stroke;
  }

  .cursor {
    stroke: var(--text-3);
    vector-effect: non-scaling-stroke;
  }

  .scale,
  .when {
    position: absolute;
    font-size: 11px;
    color: var(--text-3);
    pointer-events: none;
    font-variant-numeric: tabular-nums;
  }

  .scale.top {
    top: 0;
    left: 2px;
  }

  .scale.mid {
    top: calc(50% - 14px);
    left: 2px;
  }

  .when {
    top: 0;
    right: 2px;
  }

  .axis {
    display: flex;
    justify-content: space-between;
    font-size: 11px;
    color: var(--text-3);
    margin: 3px 0 8px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    font-variant-numeric: tabular-nums;
  }

  th,
  td {
    padding: 3px 0;
    text-align: right;
    font-weight: 400;
  }

  thead th {
    color: var(--text-3);
    font-size: 12px;
  }

  tbody th {
    text-align: left;
    color: var(--text-2);
  }
</style>
