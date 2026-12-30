<script lang="ts">
  import Sheet from './Sheet.svelte';
  import Icon from './Icon.svelte';
  import Files from './Files.svelte';
  import TransferDetails from './TransferDetails.svelte';
  import { api, baseName, isMobile, isWeb, pickDestinationFolder } from '../lib/api';
  import { files, formatBytes, splitSasWords, transferStatus } from '../lib/format';
  import { people, viaOf } from '../lib/people';
  import { count, without } from '../lib/ranges';
  import type { Ranges, TransferSummary } from '../lib/types';
  import { isForeign, peerLabel, modules } from '../lib/via';

  export let offer: TransferSummary;
  export let defaultDownloadDir: string;
  export let onAccept: (id: string, files: Ranges | null, destDir: string) => void;
  export let onReject: (id: string) => void;
  export let onVerifyPeer: (peerId: string) => void;
  export let onBlock: (peerId: string, name: string) => void;
  export let onClose: () => void;
  export let speed = 0;

  /** What isn't wanted, while that's asked. */
  let left: Ranges = [];
  let leftBytes: Ranges = [];
  $: all = offer.counts.files;
  $: wanted = all - count(left);
  $: size = offer.bytes_total - count(leftBytes);
  let destDir = offer.dest_dir || defaultDownloadDir;
  /** In that folder. */
  let free: number | null = null;
  $: if (deciding) void api.freeSpace(destDir).then((bytes) => (free = bytes), () => (free = null));
  $: tight = deciding && free !== null && free < size;
  let showWords = false;

  $: name = peerLabel(offer, $modules);
  $: deciding = offer.status.state === 'awaiting_decision';
  $: info = transferStatus(offer);
  $: via = viaOf(offer, $people, $modules);
  $: words = splitSasWords(offer.sas);

  const accept = () =>
    onAccept(offer.id, left.length === 0 ? null : left.reduce<Ranges>(without, [[0, all]]), destDir);

  async function changeDest() {
    const picked = await pickDestinationFolder(destDir);
    if (picked) destDir = picked;
  }
</script>

{#snippet answer()}
  <div class="footer">
    <button type="button" class="btn" onclick={() => onReject(offer.id)}>Decline</button>
    <button type="button" class="btn primary" disabled={wanted === 0} onclick={accept}>
      {left.length === 0 ? 'Accept' : `Accept ${files(wanted)} · ${formatBytes(size)}`}
    </button>
  </div>
{/snippet}

<Sheet title="{offer.role === 'Receiver' ? 'From' : 'To'} {name}" {onClose} footer={deciding ? answer : null}>
  {#if deciding && offer.stranger}
    <div class="group stranger">
      <p>Not one of your contacts: anyone can call themselves {name}. Accepting adds them.</p>
      <button type="button" class="btn plain" onclick={() => onBlock(offer.peer, name)}>Decline and block</button>
    </div>
  {/if}

  <!-- Only worth asking before anything goes to or comes from someone we
       haven't verified; once files are moving it's too late to matter. -->
  {#if (deciding || offer.status.state === 'offered') && !offer.peer_verified && !isForeign(offer)}
    <div class="group sas">
      <button type="button" class="sas-head" onclick={() => (showWords = !showWords)} aria-expanded={showWords}>
        <Icon name="shield" size={18} />
        <span>Not verified yet · {showWords ? 'hide' : 'check safety words'}</span>
      </button>
      {#if showWords}
        <p class="sas-hint">
          Ask {name} if they see the same words: {deciding ? 'on this transfer, or on' : 'in the question, or on'} your page in their list of people.
        </p>
        <div class="words">
          {#each words as w}<span>{w}</span>{/each}
        </div>
        <button type="button" class="btn plain" onclick={() => onVerifyPeer(offer.peer)}>They match</button>
      {/if}
    </div>
  {/if}

  {#if via}<p class="via">Via {via}</p>{/if}

  {#if offer.message}
    <p class="message">“{offer.message}”</p>
  {/if}

  {#if !deciding}
    <TransferDetails t={offer} {speed} />
  {/if}

  {#if !offer.listing}
    <h3 class="group-title">
      {files(all)} · {formatBytes(offer.bytes_total)}
      {#if !deciding && !info.isPaused}· {info.label}{/if}
    </h3>
    <!-- Why it waits is said above. -->
    {#if info.reason && !info.isPaused}
      <p class="hint" class:bad={info.tone === 'danger'}>{info.reason}</p>
    {/if}
    {#if offer.counts.without > 0}
      <p class="hint bad">Without {files(offer.counts.without)} that couldn't be sent.</p>
    {/if}
    <Files t={offer} bind:left bind:leftBytes />
  {/if}

  {#if deciding && !isMobile && !isWeb}
    <h3 class="group-title">Save to</h3>
    <div class="group">
      <button type="button" class="cell" onclick={changeDest}>
        <Icon name="folder" size={18} />
        <span class="cell-main" title={destDir}>
          <span class="cell-title">{baseName(destDir) || destDir}</span>
          <span class="cell-sub">{destDir}</span>
        </span>
        <span class="btn plain">Change</span>
      </button>
    </div>
  {/if}
  {#if tight}
    <p class="hint bad">Only {formatBytes(free!)} free {isWeb || isMobile ? 'on this device' : 'there'}, so it may not fit.</p>
  {/if}
</Sheet>

<style>
  .via {
    margin: 0 0 10px;
    font-size: 13px;
    color: var(--text-2);
  }

  .sas {
    padding: 10px 16px 6px;
    margin-bottom: 4px;
  }

  .sas-head {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 0 0 6px;
    background: none;
    border: 0;
    font: inherit;
    font-size: 14px;
    color: var(--text-2);
    text-align: left;
    cursor: pointer;
  }

  .stranger {
    padding: 12px 16px 6px;
    margin-bottom: 12px;
    font-size: 14px;
  }

  .stranger p {
    margin: 0 0 4px;
  }

  .sas-hint {
    margin: 4px 0 0;
    font-size: 14px;
    color: var(--text-2);
  }

  .words {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 10px 0 4px;
  }

  .words span {
    padding: 4px 10px;
    border-radius: 8px;
    background: var(--surface-2);
    font-weight: 600;
  }

  .message {
    margin: 14px 4px 0;
    font-size: 16px;
  }

  .hint {
    margin: 6px 4px 0;
    font-size: 12px;
    color: var(--text-3);
  }

  .bad {
    color: var(--danger);
  }

  .footer {
    display: grid;
    grid-template-columns: 1fr 2fr;
    gap: 10px;
  }

  .footer .btn {
    min-height: 48px;
  }
</style>
