<script lang="ts">
  import FileTypeIcon from './FileTypeIcon.svelte';
  import { pickDestinationFolder } from '../lib/api';
  import {
    classifyFileType,
    formatBytes,
    hashPrefix,
    splitSasWords,
  } from '../lib/format';
  import {
    computeOfferSummary,
    createOfferDraft,
    previewDestinationPath,
    setAllOfferFiles,
    setOfferDestDir,
    toggleOfferFile,
    type OfferDraft,
  } from '../lib/offer';
  import type { TransferSummary } from '../lib/types';

  export let offer: TransferSummary;
  export let defaultDownloadDir: string;
  export let onAccept: (id: string, files: number[], destDir: string) => Promise<void>;
  export let onReject: (id: string) => Promise<void>;
  export let onVerifyPeer: (peerId: string) => Promise<void>;
  export let onClose: () => void;

  let draft: OfferDraft = createOfferDraft(offer, defaultDownloadDir);
  let lastOfferId = offer.id;
  let busy = false;
  let verifying = false;
  let verifiedNow = offer.peer_verified;

  $: if (offer.id !== lastOfferId) {
    lastOfferId = offer.id;
    draft = createOfferDraft(offer, defaultDownloadDir);
    verifiedNow = offer.peer_verified;
  }

  $: summary = computeOfferSummary(offer, draft);
  $: sasWords = splitSasWords(offer.sas);

  async function chooseFolder() {
    const picked = await pickDestinationFolder(draft.destDir);
    if (picked) {
      draft = setOfferDestDir(draft, picked);
    }
  }

  async function markVerified() {
    verifying = true;
    try {
      await onVerifyPeer(offer.peer);
      verifiedNow = true;
    } finally {
      verifying = false;
    }
  }

  async function accept() {
    if (!summary.canAccept || busy) return;
    busy = true;
    try {
      await onAccept(offer.id, summary.selectedIndices, draft.destDir);
    } finally {
      busy = false;
    }
  }

  async function reject() {
    if (busy) return;
    busy = true;
    try {
      await onReject(offer.id);
    } finally {
      busy = false;
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && !busy) {
      onClose();
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="modal-backdrop" role="presentation">
  <div
    class="modal-panel offer-modal"
    role="dialog"
    aria-modal="true"
    aria-labelledby="offer-title"
  >
    <div class="offer-header">
      <div>
        <div class="offer-eyebrow">Incoming transfer</div>
        <h2 id="offer-title" class="offer-title">
          {offer.peer_name || 'Unknown device'}
        </h2>
        <div class="offer-identity">
          <span class="mono fp-text">{offer.peer_fingerprint}</span>
          {#if verifiedNow}
            <span class="pill pill-success">Verified contact</span>
          {:else}
            <span class="pill pill-warning">Unverified device</span>
          {/if}
        </div>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" onclick={onClose} aria-label="Close">
        Later
      </button>
    </div>

    {#if !verifiedNow}
      <div class="sas-card unverified" role="region" aria-label="Identity verification">
        <div class="sas-copy">
          <div class="sas-title">Compare these words with the sender</div>
          <p class="sas-desc">
            If both devices show the exact same five words, this connection is authentic and
            free of interception.
          </p>
        </div>
        <div class="sas-words">
          {#each sasWords as word}
            <span class="sas-chip mono">{word}</span>
          {/each}
        </div>
        <div class="sas-actions">
          <button
            type="button"
            class="btn btn-sm"
            disabled={verifying}
            onclick={markVerified}
          >
            {verifying ? 'Saving…' : 'Words match — mark as verified'}
          </button>
        </div>
      </div>
    {:else}
      <div class="sas-inline">
        <span class="sas-inline-label">SAS words:</span>
        <span class="mono">{offer.sas}</span>
      </div>
    {/if}

    {#if offer.message}
      <div class="offer-message">
        <span class="msg-label">Message</span>
        <p class="msg-body">{offer.message}</p>
      </div>
    {/if}

    <div class="dest-box">
      <div class="dest-head">
        <div>
          <div class="dest-label">Destination folder</div>
          <div class="dest-path mono">{draft.destDir}</div>
        </div>
        <button type="button" class="btn btn-sm" onclick={chooseFolder}>
          Change
        </button>
      </div>
    </div>

    <div class="files-section">
      <div class="files-toolbar">
        <label class="select-all">
          <input
            type="checkbox"
            checked={summary.allSelected}
            indeterminate={!summary.allSelected && !summary.noneSelected}
            onchange={(e) => {
              draft = setAllOfferFiles(draft, offer.files, e.currentTarget.checked);
            }}
          />
          <span>
            {summary.selectedCount} of {summary.totalFiles} file{summary.totalFiles === 1 ? '' : 's'}
          </span>
        </label>
        <div class="size-summary mono">
          {#if summary.selectedCount !== summary.totalFiles}
            {formatBytes(summary.selectedBytes)} selected ·
          {/if}
          Total {formatBytes(summary.totalBytes)}
        </div>
      </div>

      <ul class="offer-files" aria-label="Files in offer">
        {#each offer.files as file (file.index)}
          {@const checked = Boolean(draft.selected[file.index])}
          {@const resolved = previewDestinationPath(draft.destDir, file.path)}
          <li class="offer-file-row" class:unchecked={!checked}>
            <label class="file-check-label">
              <input
                type="checkbox"
                {checked}
                onchange={() => {
                  draft = toggleOfferFile(draft, file.index);
                }}
              />
              <span class="file-icon">
                <FileTypeIcon category={classifyFileType(file.path, file.mime)} />
              </span>
              <span class="file-details">
                <span class="file-path mono">{file.path}</span>
                <span class="file-sub">
                  <span class="mono" title="BLAKE3 root: {file.root}">
                    #{hashPrefix(file.root, 12)}
                  </span>
                  <span>→</span>
                  <span class="mono dest-preview" title={resolved}>{resolved}</span>
                </span>
              </span>
              <span class="file-size mono">{formatBytes(file.size)}</span>
            </label>
          </li>
        {/each}
      </ul>
    </div>

    <div class="offer-footer">
      <button type="button" class="btn btn-danger" disabled={busy} onclick={reject}>
        Reject
      </button>
      <button
        type="button"
        class="btn btn-primary"
        disabled={busy || !summary.canAccept}
        onclick={accept}
      >
        {#if busy}
          Accepting…
        {:else}
          Accept ({formatBytes(summary.selectedBytes)})
        {/if}
      </button>
    </div>
  </div>
</div>

<style>
  .offer-modal {
    max-width: 680px;
  }

  .offer-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }

  .offer-eyebrow {
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--accent);
  }

  .offer-title {
    margin: 2px 0 6px;
    font-size: 20px;
    font-weight: 650;
  }

  .offer-identity {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .fp-text {
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .sas-card {
    padding: 14px;
    border-radius: var(--radius-md);
    background: var(--bg-canvas);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .sas-card.unverified {
    border-color: var(--border-strong);
  }

  .sas-title {
    font-weight: 600;
    font-size: 13.5px;
  }

  .sas-desc {
    margin: 2px 0 0;
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .sas-words {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }

  .sas-chip {
    padding: 5px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: 13px;
    font-weight: 600;
  }

  .sas-actions {
    display: flex;
    justify-content: flex-start;
  }

  .sas-inline {
    font-size: 12.5px;
    color: var(--text-secondary);
    display: flex;
    gap: 8px;
    align-items: center;
  }

  .sas-inline-label {
    font-weight: 600;
  }

  .offer-message {
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
  }

  .msg-label {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
  }

  .msg-body {
    margin: 2px 0 0;
    font-size: 13.5px;
  }

  .dest-box {
    padding: 12px 14px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-canvas);
  }

  .dest-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }

  .dest-label {
    font-size: 12px;
    color: var(--text-secondary);
    font-weight: 600;
  }

  .dest-path {
    margin-top: 2px;
    font-size: 12.5px;
    word-break: break-all;
  }

  .files-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .files-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    font-size: 13px;
  }

  .select-all {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-weight: 600;
    cursor: pointer;
  }

  .size-summary {
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .offer-files {
    list-style: none;
    margin: 0;
    padding: 0;
    max-height: 250px;
    overflow-y: auto;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: var(--bg-canvas);
  }

  .offer-file-row {
    border-bottom: 1px solid var(--border-subtle);
  }

  .offer-file-row:last-child {
    border-bottom: none;
  }

  .offer-file-row.unchecked {
    opacity: 0.55;
  }

  .file-check-label {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    cursor: pointer;
  }

  .file-check-label input {
    margin-top: 3px;
  }

  .file-icon {
    color: var(--text-secondary);
    margin-top: 1px;
    flex-shrink: 0;
  }

  .file-details {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .file-path {
    font-size: 13px;
    font-weight: 550;
    word-break: break-all;
  }

  .file-sub {
    font-size: 11.5px;
    color: var(--text-muted);
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
    align-items: center;
  }

  .dest-preview {
    word-break: break-all;
  }

  .file-size {
    font-size: 12.5px;
    color: var(--text-secondary);
    flex-shrink: 0;
  }

  .offer-footer {
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    padding-top: 4px;
  }
</style>
