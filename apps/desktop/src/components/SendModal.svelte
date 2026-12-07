<script lang="ts">
  import { pickFilesOrFolders } from '../lib/api';
  import { initialsFor, shortPeerId } from '../lib/format';
  import type { PeerEntry, PeerRecord } from '../lib/types';

  export let initialPaths: string[] = [];
  export let initialRecipient: string | null = null;
  export let peers: PeerEntry[] = [];
  export let nearby: PeerRecord[] = [];
  export let onSend: (to: string, paths: string[], message: string | null) => Promise<void>;
  export let onClose: () => void;

  let paths: string[] = [...initialPaths];
  let recipient = initialRecipient ?? '';
  let manualTarget = '';
  let message = '';
  let sending = false;

  $: savedIds = new Set(peers.map((p) => p.peer).filter((id): id is string => Boolean(id)));
  $: nearbyOnly = nearby.filter((r) => !savedIds.has(r.peer));
  $: effectiveTarget = manualTarget.trim() || recipient;
  $: canSend = paths.length > 0 && effectiveTarget.length > 0 && !sending;

  async function addFiles(directory: boolean) {
    const picked = await pickFilesOrFolders(directory);
    if (!picked || picked.length === 0) return;
    const set = new Set([...paths, ...picked]);
    paths = Array.from(set);
  }

  function removePath(idx: number) {
    paths = paths.filter((_, i) => i !== idx);
  }

  async function submit() {
    if (!canSend) return;
    sending = true;
    try {
      await onSend(effectiveTarget, paths, message.trim() || null);
    } finally {
      sending = false;
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && !sending) {
      onClose();
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="modal-backdrop" role="presentation">
  <div class="modal-panel" role="dialog" aria-modal="true" aria-labelledby="send-modal-title">
    <div class="modal-head">
      <div>
        <h2 id="send-modal-title" class="modal-title">Send files</h2>
        <p class="modal-sub">Pick items and choose who should receive them.</p>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" onclick={onClose}>Close</button>
    </div>

    <div class="section">
      <div class="section-row">
        <span class="field-label">Files or folders ({paths.length})</span>
        <div class="pick-buttons">
          <button type="button" class="btn btn-sm" onclick={() => addFiles(false)}>
            + Add files
          </button>
          <button type="button" class="btn btn-sm" onclick={() => addFiles(true)}>
            + Add folder
          </button>
        </div>
      </div>

      {#if paths.length === 0}
        <div class="empty-paths">No files selected yet.</div>
      {:else}
        <ul class="path-list">
          {#each paths as p, idx}
            <li class="path-item">
              <span class="mono path-text" title={p}>{p}</span>
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                aria-label="Remove {p}"
                onclick={() => removePath(idx)}
              >
                ×
              </button>
            </li>
          {/each}
        </ul>
      {/if}
    </div>

    <div class="section">
      <span class="field-label">Recipient</span>
      {#if peers.length > 0 || nearbyOnly.length > 0}
        <div class="person-list" role="radiogroup" aria-label="Select recipient">
          {#each peers as entry (entry.peer ?? entry.name)}
            {@const pid = entry.peer ?? ''}
            {#if pid}
              <button
                type="button"
                class="person-chip"
                class:selected={recipient === pid && !manualTarget.trim()}
                onclick={() => {
                  recipient = pid;
                  manualTarget = '';
                }}
              >
                <span class="chip-avatar">{initialsFor(entry.name, pid)}</span>
                <span class="chip-info">
                  <span class="chip-name">{entry.name || shortPeerId(pid)}</span>
                  {#if entry.verified}
                    <span class="chip-badge">Verified</span>
                  {/if}
                </span>
              </button>
            {/if}
          {/each}

          {#each nearbyOnly as rec (rec.peer)}
            <button
              type="button"
              class="person-chip"
              class:selected={recipient === rec.peer && !manualTarget.trim()}
              onclick={() => {
                recipient = rec.peer;
                manualTarget = '';
              }}
            >
              <span class="chip-avatar">{initialsFor(rec.name, rec.peer)}</span>
              <span class="chip-info">
                <span class="chip-name">{rec.name || shortPeerId(rec.peer)}</span>
                <span class="chip-badge">Nearby</span>
              </span>
            </button>
          {/each}
        </div>
      {/if}

      <label class="manual-label" for="manual-recipient">
        Or enter a Peer ID, handle, PAKE code, or <span class="mono">fileshare://</span> URI
      </label>
      <input
        id="manual-recipient"
        class="input mono"
        type="text"
        placeholder="4721-violet-otter-tango or peer id…"
        bind:value={manualTarget}
      />
    </div>

    <div class="section">
      <label class="field-label" for="send-message">Optional note</label>
      <input
        id="send-message"
        class="input"
        type="text"
        placeholder="Add a short message for the recipient…"
        bind:value={message}
      />
    </div>

    <div class="modal-footer">
      <button type="button" class="btn" disabled={sending} onclick={onClose}>Cancel</button>
      <button type="button" class="btn btn-primary" disabled={!canSend} onclick={submit}>
        {sending ? 'Sending offer…' : 'Send'}
      </button>
    </div>
  </div>
</div>

<style>
  .modal-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }

  .modal-title {
    margin: 0;
    font-size: 19px;
    font-weight: 650;
  }

  .modal-sub {
    margin: 3px 0 0;
    color: var(--text-secondary);
    font-size: 13px;
  }

  .section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .section-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .field-label {
    font-size: 13px;
    font-weight: 600;
  }

  .pick-buttons {
    display: flex;
    gap: 6px;
  }

  .empty-paths {
    padding: 16px;
    border-radius: var(--radius-md);
    border: 1px dashed var(--border-strong);
    text-align: center;
    color: var(--text-muted);
    font-size: 13px;
  }

  .path-list {
    list-style: none;
    margin: 0;
    padding: 4px;
    max-height: 150px;
    overflow-y: auto;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: var(--bg-canvas);
  }

  .path-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 4px 8px;
  }

  .path-text {
    font-size: 12px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .person-list {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  .person-chip {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 7px 11px;
    border-radius: 999px;
    border: 1px solid var(--border-subtle);
    background: var(--bg-canvas);
    transition: border-color 140ms var(--ease), background-color 140ms var(--ease);
  }

  .person-chip.selected {
    border-color: var(--accent);
    background: var(--accent-soft);
  }

  .chip-avatar {
    width: 24px;
    height: 24px;
    border-radius: 999px;
    background: var(--bg-surface);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 11px;
    font-weight: 650;
  }

  .chip-info {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .chip-name {
    font-size: 13px;
    font-weight: 550;
  }

  .chip-badge {
    font-size: 11px;
    color: var(--success);
    font-weight: 600;
  }

  .manual-label {
    font-size: 12px;
    color: var(--text-secondary);
    margin-top: 2px;
  }

  .modal-footer {
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    padding-top: 4px;
  }
</style>
