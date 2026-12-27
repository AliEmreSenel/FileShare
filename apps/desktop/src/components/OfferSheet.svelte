<script lang="ts">
  import Sheet from './Sheet.svelte';
  import Icon from './Icon.svelte';
  import TransferDetails from './TransferDetails.svelte';
  import { baseName, isMobile, isWeb, pickDestinationFolder } from '../lib/api';
  import { api } from '../lib/api';
  import { fileCount, formatBytes, missingCount, splitSasWords, transferStatus } from '../lib/format';
  import type { FilePriority, TransferSummary } from '../lib/types';
  import { isForeign, peerLabel, modules, transferVia } from '../lib/via';

  export let offer: TransferSummary;
  export let defaultDownloadDir: string;
  export let onAccept: (id: string, files: number[] | null, destDir: string) => void;
  export let onReject: (id: string) => void;
  export let onVerifyPeer: (peerId: string) => void;
  export let onBlock: (peerId: string, name: string) => void;
  export let onClose: () => void;
  export let speed = 0;

  /** The files that aren't wanted. */
  let left: Record<number, boolean> = {};
  // Thousands of rows would take the window seconds each time. Those that
  // failed come first then.
  let most = 200;
  $: rows =
    offer.files.length > most
      ? [...offer.files].sort((a, b) => Number(!!(b.failed ?? b.waits)) - Number(!!(a.failed ?? a.waits))).slice(0, most)
      : offer.files;
  let destDir = offer.dest_dir || defaultDownloadDir;
  /** In that folder. */
  let free: number | null = null;
  $: if (deciding) void api.freeSpace(destDir).then((bytes) => (free = bytes), () => (free = null));
  $: tight = deciding && free !== null && free < (canChoose ? chosenBytes : offer.bytes_total);
  let showWords = false;

  $: name = peerLabel(offer, $modules);
  $: deciding = offer.status === 'AwaitingDecision';
  // Of many files, the first come before the rest.
  $: listed = offer.files.length >= (offer.short?.files ?? 0);
  $: canChoose = deciding && listed && offer.files.length > 1 && !foreign && !offer.parts;
  $: chosen = offer.files.filter((f) => !left[f.index]);
  $: chosenBytes = chosen.reduce((a, f) => a + f.size, 0);
  $: info = transferStatus(offer);
  $: via = transferVia(offer, $modules);
  $: foreign = isForeign(offer);
  // Torrent-style ordering of what's still to come, for incoming transfers.
  $: canPrioritise = offer.role === 'Receiver' && offer.status === 'Active' && offer.files.length > 1 && !offer.parts;
  $: count = fileCount(offer);
  $: missed = missingCount(offer);
  let priorityError = '';
  /** How often it couldn't be changed: the choices start over then, as they stay
   * as they were made otherwise. */
  let refused = 0;
  async function setPriority(index: number, p: FilePriority) {
    priorityError = '';
    try {
      await api.setFilePriority(offer.id, [index], p);
    } catch (e) {
      refused++;
      priorityError = String(e);
    }
  }
  $: words = splitSasWords(offer.sas);

  // Received files: open them, or show them in the file manager. A browser
  // saves them once more, in case it didn't.
  $: canOpen = (isWeb || !isMobile) && offer.role === 'Receiver';
  $: firstSaved = offer.files.find((f) => f.complete && f.destination)?.destination ?? null;
  let openError = '';
  async function openFile(path: string, reveal = false) {
    openError = '';
    try {
      await (reveal ? api.revealPath(offer.id, path) : api.openPath(offer.id, path));
    } catch (e) {
      openError = String(e);
    }
  }

  async function changeDest() {
    const picked = await pickDestinationFolder(destDir);
    if (picked) destDir = picked;
  }
</script>

<Sheet title={deciding ? `From ${name}` : offer.role === 'Receiver' ? `From ${name}` : `To ${name}`} {onClose}>
  {#if deciding && offer.stranger}
    <div class="group stranger">
      <p>Not one of your contacts: anyone can call themselves {name}. Accepting adds them.</p>
      <button type="button" class="btn plain" onclick={() => onBlock(offer.peer, name)}>Decline and block</button>
    </div>
  {/if}

  <!-- Only worth asking before anything goes to or comes from someone we
       haven't verified; once files are moving it's too late to matter. -->
  {#if (deciding || offer.status === 'Offered') && !offer.peer_verified && !foreign}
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

  <p class="via">Via {via}</p>

  {#if offer.message}
    <p class="message">“{offer.message}”</p>
  {/if}

  {#if !deciding}
    <TransferDetails t={offer} {speed} />
  {/if}

  <h3 class="group-title">
    {count.toLocaleString()} {count === 1 ? 'file' : 'files'} · {formatBytes(offer.bytes_total)}
    {#if !deciding}· {info.label}{/if}
  </h3>
  <!-- What's below says these two. -->
  {#if info.reason && !offer.paused_reason && !offer.preparing}
    <p class="hint" class:bad={info.tone === 'danger'}>{info.reason}</p>
  {/if}
  {#if offer.parts}
    <p class="hint">
      {#if deciding}
        Too many to choose from: you get all of them. These are the first ones.
      {:else}
        {offer.parts.done.toLocaleString()} are there{missed ? `, and ${missed.toLocaleString()} couldn't be sent` : ''}. These are the ones it's at.
      {/if}
    </p>
  {/if}
  <div class="group files">
    {#each (offer.parts?.which ?? []).slice(0, most) as [path, why]}
      <div class="cell">
        <Icon name="file" size={18} />
        <span class="cell-main">
          <span class="cell-title">{baseName(path)}</span>
          <span class="cell-sub bad">{why}</span>
        </span>
        <Icon name="alert" size={18} />
      </div>
    {/each}
    {#each rows as f (f.index)}
      <label class="cell">
        <Icon name="file" size={18} />
        <span class="cell-main">
          <span class="cell-title">{baseName(f.path)}</span>
          {#if f.failed}
            <span class="cell-sub bad">{f.failed}</span>
          {:else if f.waits}
            <span class="cell-sub bad">{f.waits}</span>
          {:else if f.path.includes('/')}
            <span class="cell-sub">in {f.path.split('/').slice(0, -1).join('/')}</span>
          {/if}
          {#if offer.status === 'Active' && f.accepted && !f.complete && !f.failed && f.size > 0}
            <span class="fbar"><span style="width:{Math.min(100, (f.bytes_done / f.size) * 100)}%"></span></span>
          {/if}
        </span>
        <span class="muted size">{formatBytes(f.size)}</span>
        {#if canChoose}
          <input type="checkbox" checked={!left[f.index]} onchange={(e) => (left[f.index] = !e.currentTarget.checked)} />
        {:else if canPrioritise && f.accepted && !f.complete && !f.failed}
          {#key refused}
            <select
              class="prio"
              aria-label="Priority of {baseName(f.path)}"
              value={f.priority ?? 'normal'}
              onchange={(e) => setPriority(f.index, (e.currentTarget as HTMLSelectElement).value as FilePriority)}
            >
              <option value="high">First</option>
              <option value="normal">Normal</option>
              <option value="low">Last</option>
              <option value="skip">Skip</option>
            </select>
          {/key}
        {:else if f.failed}
          <Icon name="alert" size={18} />
        {:else if canOpen && f.complete && f.destination}
          <button type="button" class="btn plain open" onclick={(e) => { e.preventDefault(); void openFile(f.destination!); }}>{isWeb ? 'Save' : 'Open'}</button>
        {:else if f.complete}
          <Icon name="check" size={18} />
        {/if}
      </label>
    {/each}
    {#if listed && offer.files.length > rows.length}
      <button type="button" class="cell more" onclick={() => (most *= 2)}>
        Show more. These are {rows.length.toLocaleString()} of {offer.files.length.toLocaleString()}.
      </button>
    {/if}
  </div>
  {#if canOpen && !isWeb && firstSaved}
    <button type="button" class="btn plain reveal" onclick={() => openFile(firstSaved!, true)}>
      <Icon name="folder" size={16} /> Show in folder
    </button>
  {/if}
  {#if openError}<p class="hint bad">{openError}</p>{/if}

  {#if canPrioritise}
    <p class="hint">Files marked First finish before the rest, so you can open them sooner. Skipped files aren't downloaded.</p>
  {/if}
  {#if priorityError}<p class="hint bad">{priorityError}</p>{/if}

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

  <svelte:fragment slot="footer">
    {#if deciding}
      <div class="footer">
        <button type="button" class="btn" onclick={() => onReject(offer.id)}>Decline</button>
        <button
          type="button"
          class="btn primary"
          disabled={chosen.length === 0}
          onclick={() => onAccept(offer.id, chosen.length === offer.files.length ? null : chosen.map((f) => f.index), destDir)}
        >
          {chosen.length === offer.files.length
            ? 'Accept'
            : `Accept ${chosen.length} · ${formatBytes(chosenBytes)}`}
        </button>
      </div>
    {:else}
      <button type="button" class="btn block" onclick={onClose}>Done</button>
    {/if}
  </svelte:fragment>
</Sheet>

<style>
  .open {
    min-height: 30px;
    padding: 0 8px;
  }

  .reveal {
    margin: 6px 0 0;
    gap: 6px;
  }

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

  .files {
    max-height: 46vh;
    overflow-y: auto;
  }

  .size {
    font-size: 13px;
  }

  .prio {
    font: inherit;
    font-size: 13px;
    padding: 3px 4px;
    border-radius: 6px;
    border: 1px solid var(--border, var(--surface-2));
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

  .footer {
    display: grid;
    grid-template-columns: 1fr 2fr;
    gap: 10px;
  }

  .footer .btn {
    min-height: 48px;
  }
</style>
