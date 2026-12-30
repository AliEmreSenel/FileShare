<script lang="ts">
  import Icon from './Icon.svelte';
  import Row from './Row.svelte';
  import { describeFiles, donePct, files, formatBytes, formatSpeed, inLine, lookingText, OFFLINE, transferStatus } from '../lib/format';
  import { isMobile, isWeb } from '../lib/api';
  import type { TransferSummary } from '../lib/types';
  import { people, seedOf, viaOf } from '../lib/people';
  import { canPause, canSend, cutOff, peerLabel, modules, saving, unsaved } from '../lib/via';

  export let t: TransferSummary;
  export let speed = 0;
  /** It just finished in front of you. */
  export let celebrate = false;
  export let onOpen: (t: TransferSummary) => void;
  export let onAccept: (t: TransferSummary) => void;
  export let onDecline: (t: TransferSummary) => void;
  export let onPause: (id: string) => void;
  export let onResume: (id: string) => void;
  export let onCancel: (t: TransferSummary) => void;
  export let onSendAgain: (id: string) => void;
  export let onRemove: (id: string) => void;
  /** Only in a browser, which may not have saved it. */
  export let onSave: ((t: TransferSummary) => void) | null = null;

  $: name = peerLabel(t, $modules);
  $: info = transferStatus(t);
  $: via = viaOf(t, $people, $modules);
  $: incoming = t.role === 'Receiver';
  $: state = t.status.state;
  $: needsDecision = state === 'awaiting_decision';
  $: pct = state === 'active' ? donePct(t) : null;
  $: lost = $unsaved.has(t.id);
  $: bad = info.tone === 'danger' || t.counts.without > 0 || lost;
  $: badge = (bad ? 'failed' : state === 'completed' ? 'done' : null) as 'done' | 'failed' | null;
  $: what = describeFiles(t);
  // Every value the line reads is passed in: `$:` only re-runs when a value
  // named here changes, not ones read inside the function.
  $: line = lost
    ? `${what} · came in, but couldn't be saved. Press "Save" to try again`
    : `${needsDecision ? '' : `${what} · `}${statusLine(t, info, speed, what, $cutOff)}`;

  function statusLine(t: TransferSummary, info: ReturnType<typeof transferStatus>, speed: number, what: string, cutOff: boolean): string {
    const size = formatBytes(t.bytes_total);
    const say = inLine(info.label, t.peer_name);
    switch (t.status.state) {
      case 'awaiting_decision':
        return `${t.stranger ? "isn't in your contacts · " : ''}wants to send ${what} · ${size}`;
      case 'completed':
        return `${size}${t.counts.without ? ` · without ${files(t.counts.without)} that couldn't be sent` : ''}`;
      case 'rejected':
      case 'cancelled':
        return `${say}${info.reason ? `: ${info.reason}` : ''}`;
    }
    const active = t.status.state === 'active';
    const far = `${formatBytes(t.bytes_done)} of ${size}`;
    // How far it is shows beside it.
    if (info.isPaused) return `${say}${(info.tone === 'danger' || t.refused) && info.reason ? `: ${info.reason}` : ''}`;
    if (t.listing) return inLine(lookingText(t));
    if (info.tone === 'danger' || t.version) return `${active ? `${far} · ` : ''}${say}: ${info.reason}`;
    if (!active) {
      const unheard = cutOff ? "they'll be asked once you're connected" : "they'll be asked when their device is online";
      // It can't send from there otherwise.
      return `${t.unheard ? unheard : 'waiting for them to accept'}${isWeb ? '. Keep this page open' : isMobile ? '. Keep FileShare open' : ''}`;
    }
    if (info.label === OFFLINE) return `${far} · not connected. It goes on by itself`;
    const n = t.shared?.here;
    const how = [
      far,
      speed > 0 && formatSpeed(speed),
      n && `${t.paths.length > 0 ? 'also ' : ''}from ${n} ${n === 1 ? 'other' : 'others'}`,
    ];
    return how.filter(Boolean).join(' · ');
  }
</script>

<Row
  {name}
  seed={seedOf(t, $people)}
  {badge}
  attention={needsDecision}
  {celebrate}
  {pct}
  paused={info.isPaused}
  {bad}
  {line}
  onOpen={() => onOpen(t)}
>
  {#snippet title()}
    {needsDecision ? '' : incoming ? 'From ' : 'To '}<bdi>{name}</bdi>{#if via}<span class="via"> · {via}</span>{/if}
  {/snippet}
  {#snippet actions()}
    {#if needsDecision}
      <button type="button" class="btn" onclick={() => onDecline(t)}>Decline</button>
      <button type="button" class="btn primary" onclick={() => onAccept(t)}>Accept</button>
    {:else if info.isTerminal}
      {#if $saving.has(t.id)}
        <span class="muted" role="status">Getting it ready to save…</span>
      {:else if onSave && incoming && state === 'completed'}
        <button type="button" class="btn plain" onclick={() => onSave(t)}>Save</button>
      {/if}
      {#if state !== 'completed' && !incoming && canSend(t, $modules)}
        <button type="button" class="icon-btn" aria-label="Send again" title="Send again" onclick={() => onSendAgain(t.id)}>
          <Icon name="retry" size={18} />
        </button>
      {/if}
      <button type="button" class="icon-btn" aria-label="Remove from list" onclick={() => onRemove(t.id)}>
        <Icon name="close" size={18} />
      </button>
    {:else}
      {#if t.waits?.some((w) => w.mine && w.reason === 'paused')}
        <button type="button" class="icon-btn" aria-label="Resume" onclick={() => onResume(t.id)}>
          <Icon name="play" size={18} />
        </button>
      {:else if (state === 'active' || t.listing) && canPause(t, $modules)}
        <button type="button" class="icon-btn" aria-label="Pause" onclick={() => onPause(t.id)}>
          <Icon name="pause" size={18} />
        </button>
      {/if}
      <button type="button" class="icon-btn" aria-label="Cancel" onclick={() => onCancel(t)}>
        <Icon name="close" size={18} />
      </button>
    {/if}
  {/snippet}
</Row>
