<script lang="ts">
  import Avatar from './Avatar.svelte';
  import Confetti from './Confetti.svelte';
  import Icon from './Icon.svelte';
  import { describeFiles, formatBytes, formatSpeed, hashingPct, inLine, missingCount, OFFLINE, transferStatus } from '../lib/format';
  import { isMobile, isWeb } from '../lib/api';
  import type { TransferSummary } from '../lib/types';
  import { people, seedOf } from '../lib/people';
  import { canPause, canRetry, peerLabel, modules, saving, transferVia } from '../lib/via';

  export let t: TransferSummary;
  export let speed = 0;
  /** It just finished in front of you. */
  export let celebrate = false;
  export let onOpen: (t: TransferSummary) => void;
  export let onAccept: (t: TransferSummary) => void;
  export let onDecline: (t: TransferSummary) => void;
  export let onPause: (id: string) => void;
  export let onResume: (id: string) => void;
  export let onCancel: (id: string) => void;
  export let onRetry: (id: string) => void;
  export let onRemove: (id: string) => void;
  /** Only in a browser, which may not have saved it. */
  export let onSave: ((t: TransferSummary) => void) | null = null;

  $: name = peerLabel(t, $modules);
  $: info = transferStatus(t);
  $: via = transferVia(t, $modules);
  $: someFailed = missingCount(t) > 0;
  $: incoming = t.role === 'Receiver';
  $: needsDecision = t.status === 'AwaitingDecision';
  $: active = t.status === 'Active';
  $: failed = typeof t.status === 'object' && 'Failed' in t.status;
  // Reading and hashing (before sending, or checking after a restart).
  $: hashing = t.preparing ?? (t.checking ? t.checking_progress : null) ?? null;
  $: pct = hashing ? hashingPct(hashing) : t.bytes_total > 0 ? Math.min(100, (t.bytes_done / t.bytes_total) * 100) : 0;
  $: badge = (info.tone === 'danger' || someFailed ? 'failed' : t.status === 'Completed' ? 'done' : null) as 'done' | 'failed' | null;
  $: what = describeFiles(t);
  // Every value the line reads is passed in: `$:` only re-runs when a value
  // named here changes, not ones read inside the function.
  $: line = statusLine(t, pct, info, speed, what, hashing);

  function statusLine(
    t: TransferSummary,
    pct: number,
    info: ReturnType<typeof transferStatus>,
    speed: number,
    what: string,
    hashing: unknown,
  ): string {
    const needsDecision = t.status === 'AwaitingDecision';
    const active = t.status === 'Active';
    const incoming = t.role === 'Receiver';
    const size = formatBytes(t.bytes_total);
    if (needsDecision) return `wants to send ${what} · ${size}`;
    if (t.preparing && !info.isPaused) return `${what} · ${t.bytes_total ? `preparing ${Math.floor(pct)}% of ${size}` : 'looking for the files'}`;
    if (t.status === 'Offered' && !t.preparing) {
      const waits = t.unheard ? "they'll be asked when their device is online" : 'waiting for them to accept';
      // It can't send from there otherwise.
      return `${what} · ${waits}${isWeb ? '. Keep this page open' : isMobile ? '. Keep FileShare open' : ''}`;
    }
    if (active && hashing && !info.isPaused) return `${what} · checking saved data ${Math.floor(pct)}%`;
    if (active || t.preparing) {
      if (info.isPaused) return `${what} · ${inLine(info.label)}${t.paused_reason ? `: ${t.paused_reason}` : ''}`;
      if (info.label === OFFLINE) return `${what} · ${formatBytes(t.bytes_done)} of ${size} · not connected. It goes on by itself`;
      const rate = speed > 0 ? ` · ${formatSpeed(speed)}` : '';
      return `${what} · ${formatBytes(t.bytes_done)} of ${size}${rate}`;
    }
    if (t.status === 'Completed') {
      const missed = missingCount(t);
      const note = missed ? ` · ${missed.toLocaleString()} ${missed === 1 ? 'file' : 'files'} couldn't be sent` : '';
      return `${incoming ? 'Received' : 'Sent'} ${what} · ${size}${note}`;
    }
    return `${what} · ${inLine(info.label)}${info.reason ? `: ${info.reason}` : ''}`;
  }
</script>

{#snippet pause()}
  {#if t.paused_local}
    <!-- What that does then has to be read first. -->
    <button type="button" class="icon-btn" aria-label="Resume" onclick={() => (t.paused_reason ? onOpen(t) : onResume(t.id))}>
      <Icon name="play" size={18} />
    </button>
  {:else if canPause(t, $modules)}
    <button type="button" class="icon-btn" aria-label="Pause" onclick={() => onPause(t.id)}>
      <Icon name="pause" size={18} />
    </button>
  {/if}
{/snippet}

<div class="row" class:attention={needsDecision}>
  {#if celebrate}<Confetti />{/if}
  <button type="button" class="tap" onclick={() => onOpen(t)}>
    <Avatar {name} seed={seedOf(t, $people)} size={46} {badge} />
    <span class="main">
      <span class="head">
        <span class="title">
        {#if !needsDecision}{incoming ? 'From' : 'To'} {/if}<bdi>{name}</bdi><span class="via"> · {via}</span>
        </span>
        {#if active || t.preparing}<span class="pct">{Math.floor(pct)}%</span>{/if}
      </span>
      <span class="sub" class:bad={info.tone === 'danger' || someFailed}>{line}</span>
      {#if active || t.preparing}
        <span class="bar" class:hashing={!!hashing}><span style="width:{pct}%" class:paused={info.isPaused}></span></span>
      {/if}
    </span>
  </button>

  <span class="actions">
    {#if needsDecision}
      <button type="button" class="btn" onclick={() => onDecline(t)}>Decline</button>
      <button type="button" class="btn primary" onclick={() => onAccept(t)}>Accept</button>
    {:else if active}
      {@render pause()}
      <button type="button" class="icon-btn" aria-label="Cancel" onclick={() => onCancel(t.id)}>
        <Icon name="close" size={18} />
      </button>
    {:else if t.status === 'Offered'}
      {#if t.preparing}{@render pause()}{/if}
      <button type="button" class="icon-btn" aria-label="Cancel" onclick={() => onCancel(t.id)}>
        <Icon name="close" size={18} />
      </button>
    {:else if info.isTerminal}
      {#if $saving.has(t.id)}
        <span class="muted" role="status">Getting it ready to save…</span>
      {:else if onSave && incoming && t.status === 'Completed'}
        <button type="button" class="btn plain" onclick={() => onSave(t)}>Save</button>
      {/if}
      {#if t.status !== 'Completed' && (!incoming || failed) && canRetry(t, $modules)}
        <button type="button" class="icon-btn" aria-label="Try again" onclick={() => onRetry(t.id)}>
          <Icon name="retry" size={18} />
        </button>
      {/if}
      <button type="button" class="icon-btn" aria-label="Remove from list" onclick={() => onRemove(t.id)}>
        <Icon name="close" size={18} />
      </button>
    {/if}
  </span>
</div>

<style>
  .row {
    display: flex;
    align-items: center;
    position: relative;
    gap: 8px;
    padding: 8px 12px 8px 0;
    border-radius: var(--radius);
    background: var(--surface);
    box-shadow: var(--shadow);
  }

  /* Someone is waiting for an answer: the one row that should pull the eye. */
  .row.attention {
    box-shadow: inset 0 0 0 2.5px var(--pop);
  }

  .head {
    display: flex;
    align-items: baseline;
    gap: 10px;
  }

  .head .title {
    flex: 1;
    min-width: 0;
  }

  .pct {
    font-family: var(--display);
    font-weight: 700;
    font-size: 17px;
    font-variant-numeric: tabular-nums;
    color: var(--accent);
  }

  .tap {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 6px 0 6px 15px;
    border: none;
    background: transparent;
    text-align: left;
  }

  .main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .title {
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* An offer is a question: show all of it. */
  .attention .sub {
    white-space: normal;
    overflow-wrap: anywhere;
    text-wrap: balance;
  }

  .via {
    margin-left: 0.3em;
    font-weight: 400;
    font-size: 12px;
    color: var(--text-2);
  }

  .sub {
    font-size: 13px;
    color: var(--text-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .sub.bad {
    color: var(--danger);
  }

  .bar {
    margin-top: 6px;
    height: 9px;
    border-radius: 999px;
    background: var(--surface-2);
    overflow: hidden;
  }

  .bar span {
    display: block;
    height: 100%;
    background: var(--accent);
    border-radius: 999px;
    transition: width 0.3s linear;
  }

  .bar span.paused {
    background: var(--warn);
  }

  /* Hashing, not sending: striped so it doesn't read as transfer progress. */
  .bar.hashing span {
    background: repeating-linear-gradient(
      -45deg,
      var(--accent) 0 6px,
      color-mix(in srgb, var(--accent) 55%, transparent) 6px 12px
    );
  }

  .actions {
    display: flex;
    gap: 6px;
    flex-shrink: 0;
  }

  .actions .btn {
    min-height: 34px;
    padding: 0 14px;
    font-size: 14px;
  }

  @media (max-width: 420px) {
    .attention {
      flex-wrap: wrap;
    }

    .attention .actions {
      width: 100%;
      padding-left: 75px;
    }

    .attention .actions .btn {
      flex: 1;
    }
  }
</style>
