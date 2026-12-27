<script lang="ts">
  import Icon from './Icon.svelte';
  import Row from './Row.svelte';
  import { describeFiles, donePct, formatBytes, formatSpeed, hashingOf, inLine, missingCount, OFFLINE, transferStatus } from '../lib/format';
  import { isMobile, isWeb } from '../lib/api';
  import type { TransferSummary } from '../lib/types';
  import { people, seedOf } from '../lib/people';
  import { canPause, canRetry, cutOff, peerLabel, modules, saving, transferVia, unsaved } from '../lib/via';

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
  $: hashing = hashingOf(t);
  $: pct = donePct(t);
  $: lost = $unsaved.has(t.id);
  $: badge = (info.tone === 'danger' || someFailed || lost ? 'failed' : t.status === 'Completed' ? 'done' : null) as 'done' | 'failed' | null;
  $: what = describeFiles(t);
  // Every value the line reads is passed in: `$:` only re-runs when a value
  // named here changes, not ones read inside the function.
  $: line = lost
    ? `${what} · came in, but couldn't be saved. Press "Save" to try again`
    : statusLine(t, pct, info, speed, what, hashing, $cutOff);

  function statusLine(
    t: TransferSummary,
    pct: number,
    info: ReturnType<typeof transferStatus>,
    speed: number,
    what: string,
    hashing: unknown,
    cutOff: boolean,
  ): string {
    const needsDecision = t.status === 'AwaitingDecision';
    const active = t.status === 'Active';
    const incoming = t.role === 'Receiver';
    const size = formatBytes(t.bytes_total);
    if (needsDecision) return `${t.stranger ? "isn't in your contacts · " : ''}wants to send ${what} · ${size}`;
    if (t.preparing && !info.isPaused) return `${what} · ${t.bytes_total ? `preparing ${Math.floor(pct)}% of ${size}` : 'looking for the files'}`;
    if (t.status === 'Offered' && !t.preparing) {
      const unheard = cutOff ? "they'll be asked once you're connected" : "they'll be asked when their device is online";
      const waits = t.unheard ? unheard : 'waiting for them to accept';
      // It can't send from there otherwise.
      return `${what} · ${waits}${isWeb ? '. Keep this page open' : isMobile ? '. Keep FileShare open' : ''}`;
    }
    if (active && hashing && !info.isPaused) return `${what} · checking saved data ${Math.floor(pct)}%`;
    if (active || t.preparing) {
      if (info.isPaused) return `${what} · ${inLine(info.label)}${t.paused_reason ? `: ${t.paused_reason}` : ''}`;
      if (info.label === OFFLINE) return `${what} · ${formatBytes(t.bytes_done)} of ${size} · not connected. It goes on by itself`;
      const rate = speed > 0 ? ` · ${formatSpeed(speed)}` : '';
      const n = t.shared?.here;
      const others = n ? ` · ${t.paths.length > 0 ? 'also ' : ''}from ${n} ${n === 1 ? 'other' : 'others'}` : '';
      return `${what} · ${formatBytes(t.bytes_done)} of ${size}${rate}${others}`;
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

<Row
  {name}
  seed={seedOf(t, $people)}
  {badge}
  attention={needsDecision}
  {celebrate}
  pct={active || t.preparing ? pct : null}
  paused={info.isPaused}
  hashing={!!hashing}
  bad={info.tone === 'danger' || someFailed || lost}
  {line}
  onOpen={() => onOpen(t)}
>
  {#snippet title()}
    {needsDecision ? '' : incoming ? 'From ' : 'To '}<bdi>{name}</bdi><span class="via"> · {via}</span>
  {/snippet}
  {#snippet actions()}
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
  {/snippet}
</Row>

