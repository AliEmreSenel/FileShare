<script lang="ts">
  import { onMount } from 'svelte';
  import { api, pickDestinationFolder } from '../lib/api';
  import { initialsFor, splitSasWords } from '../lib/format';
  import type { PeerEntry } from '../lib/types';

  export let contact: PeerEntry;
  export let defaultDownloadDir: string;
  export let onUpdated: () => Promise<void>;
  export let onSendTo: (peerId: string) => void;
  export let onClose: () => void;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;

  const peerId = contact.peer ?? '';
  let name = contact.name ?? '';
  let verified = contact.verified;
  let autoAccept = contact.auto_accept;
  let destDir = contact.dest_dir ?? '';
  let sasWords: string[] = [];
  let qrInput = '';
  let saving = false;
  let confirmingRemove = false;

  onMount(async () => {
    if (!peerId) return;
    try {
      const sas = await api.peerSas(peerId);
      sasWords = splitSasWords(sas);
    } catch {
      sasWords = [];
    }
  });

  async function saveChanges(patch: {
    name?: string | null;
    verified?: boolean | null;
    auto_accept?: boolean | null;
    dest_dir?: string | null;
  }) {
    if (!peerId) return;
    saving = true;
    try {
      await api.updatePeer({ peer: peerId, ...patch });
      await onUpdated();
    } catch (e) {
      onNotify('error', `Could not update contact: ${String(e)}`);
    } finally {
      saving = false;
    }
  }

  async function handleSaveName(e: SubmitEvent) {
    e.preventDefault();
    await saveChanges({ name: name.trim() });
    onNotify('success', 'Contact name saved.');
  }

  async function toggleVerified() {
    const next = !verified;
    verified = next;
    if (!next && autoAccept) {
      autoAccept = false;
      await saveChanges({ verified: false, auto_accept: false });
    } else {
      await saveChanges({ verified: next });
    }
    onNotify('success', next ? 'Contact marked as verified.' : 'Verification removed.');
  }

  async function toggleAutoAccept() {
    if (!verified) {
      onNotify('info', 'Verify this contact first before enabling auto-accept.');
      return;
    }
    const next = !autoAccept;
    autoAccept = next;
    await saveChanges({ auto_accept: next });
    onNotify('success', next ? 'Auto-accept enabled for this contact.' : 'Auto-accept disabled.');
  }

  async function chooseFolder() {
    const picked = await pickDestinationFolder(destDir || defaultDownloadDir);
    if (picked) {
      destDir = picked;
      await saveChanges({ dest_dir: picked });
      onNotify('success', 'Per-contact folder updated.');
    }
  }

  async function clearFolder() {
    destDir = '';
    await saveChanges({ dest_dir: '' });
    onNotify('success', 'Reverted to default download folder.');
  }

  async function verifyViaQr(e: SubmitEvent) {
    e.preventDefault();
    const raw = qrInput.trim();
    if (!raw) return;
    saving = true;
    try {
      const imported = await api.importQr(raw);
      if (imported === peerId) {
        verified = true;
        qrInput = '';
        await onUpdated();
        onNotify('success', 'QR key matches and contact is now verified.');
      } else {
        onNotify('info', `Imported peer ${imported.slice(0, 10)}… (different from this contact).`);
      }
    } catch (err) {
      onNotify('error', `Invalid QR URI: ${String(err)}`);
    } finally {
      saving = false;
    }
  }

  async function handleRemove() {
    if (!peerId) return;
    saving = true;
    try {
      await api.removePeer(peerId);
      await onUpdated();
      onNotify('info', 'Contact removed.');
      onClose();
    } catch (e) {
      onNotify('error', `Could not remove contact: ${String(e)}`);
    } finally {
      saving = false;
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && !saving) onClose();
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="modal-backdrop" role="presentation">
  <div class="modal-panel" role="dialog" aria-modal="true" aria-labelledby="contact-title">
    <div class="detail-head">
      <div class="identity-row">
        <div class="avatar">{initialsFor(name || contact.name, peerId)}</div>
        <div>
          <h2 id="contact-title" class="detail-name">{name || 'Unnamed contact'}</h2>
          <div class="mono detail-id">{peerId}</div>
        </div>
      </div>
      <div class="head-actions">
        {#if peerId}
          <button
            type="button"
            class="btn btn-primary btn-sm"
            onclick={() => {
              onClose();
              onSendTo(peerId);
            }}
          >
            Send files
          </button>
        {/if}
        <button type="button" class="btn btn-ghost btn-sm" onclick={onClose}>Close</button>
      </div>
    </div>

    <form class="field-group" onsubmit={handleSaveName}>
      <label class="field-label" for="contact-name-input">Display name</label>
      <div class="inline-row">
        <input
          id="contact-name-input"
          class="input"
          type="text"
          placeholder="Give this device a friendly name"
          bind:value={name}
        />
        <button type="submit" class="btn" disabled={saving}>Save</button>
      </div>
    </form>

    <div class="field-group verify-box">
      <div class="verify-top">
        <div>
          <div class="field-label">Identity verification</div>
          <p class="field-hint">
            Compare these five words in person or import their QR URI to pin this key.
          </p>
        </div>
        <button
          type="button"
          class="btn btn-sm"
          class:btn-primary={!verified}
          disabled={saving}
          onclick={toggleVerified}
        >
          {verified ? 'Verified ✓' : 'Mark as verified'}
        </button>
      </div>

      {#if sasWords.length > 0}
        <div class="sas-row">
          {#each sasWords as w}
            <span class="sas-word mono">{w}</span>
          {/each}
        </div>
      {/if}

      <form class="inline-row" onsubmit={verifyViaQr}>
        <input
          class="input mono"
          type="text"
          aria-label="Paste contact QR URI to verify"
          placeholder="fileshare://peer/..."
          bind:value={qrInput}
        />
        <button type="submit" class="btn btn-sm" disabled={saving || !qrInput.trim()}>
          Verify QR
        </button>
      </form>
    </div>

    <div class="field-group">
      <div class="toggle-row">
        <div>
          <div class="field-label">Auto-accept incoming transfers</div>
          <p class="field-hint">
            {#if verified}
              Automatically save files from this contact without prompting.
            {:else}
              Verify this contact first before enabling automatic acceptance.
            {/if}
          </p>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={autoAccept}
          class="switch"
          class:on={autoAccept}
          disabled={!verified || saving}
          onclick={toggleAutoAccept}
          aria-label="Toggle auto-accept"
        >
          <span class="thumb"></span>
        </button>
      </div>

      <div class="folder-box">
        <div class="folder-copy">
          <div class="field-label">Per-contact folder</div>
          <div class="mono folder-val">
            {destDir || `Default (${defaultDownloadDir})`}
          </div>
        </div>
        <div class="folder-btns">
          <button type="button" class="btn btn-sm" onclick={chooseFolder}>Choose…</button>
          {#if destDir}
            <button type="button" class="btn btn-ghost btn-sm" onclick={clearFolder}>Reset</button>
          {/if}
        </div>
      </div>
    </div>

    <div class="danger-row">
      {#if !confirmingRemove}
        <button
          type="button"
          class="btn btn-danger btn-sm"
          onclick={() => (confirmingRemove = true)}
        >
          Remove contact
        </button>
      {:else}
        <div class="confirm-wrap">
          <span class="confirm-text">Clear trust and hide this contact?</span>
          <button type="button" class="btn btn-sm" onclick={() => (confirmingRemove = false)}>
            Keep
          </button>
          <button type="button" class="btn btn-danger btn-sm" disabled={saving} onclick={handleRemove}>
            Confirm remove
          </button>
        </div>
      {/if}
    </div>
  </div>
</div>

<style>
  .detail-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    flex-wrap: wrap;
  }

  .identity-row {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }

  .avatar {
    width: 46px;
    height: 46px;
    border-radius: 999px;
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 700;
    font-size: 16px;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .detail-name {
    margin: 0;
    font-size: 18px;
    font-weight: 650;
  }

  .detail-id {
    font-size: 11.5px;
    color: var(--text-muted);
    word-break: break-all;
  }

  .head-actions {
    display: flex;
    gap: 6px;
  }

  .field-group {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .field-label {
    font-size: 13px;
    font-weight: 600;
  }

  .field-hint {
    margin: 2px 0 0;
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .inline-row {
    display: flex;
    gap: 8px;
  }

  .verify-box {
    padding: 14px;
    border-radius: var(--radius-md);
    background: var(--bg-canvas);
    border: 1px solid var(--border-subtle);
    gap: 10px;
  }

  .verify-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }

  .sas-row {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }

  .sas-word {
    padding: 4px 9px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    font-size: 12.5px;
    font-weight: 600;
  }

  .toggle-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }

  .switch {
    width: 44px;
    height: 24px;
    border-radius: 999px;
    border: 1px solid var(--border-strong);
    background: var(--bg-subtle);
    padding: 2px;
    position: relative;
    flex-shrink: 0;
    transition: background-color 150ms var(--ease), border-color 150ms var(--ease);
  }

  .switch.on {
    background: var(--accent);
    border-color: var(--accent);
  }

  .switch:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .thumb {
    display: block;
    width: 18px;
    height: 18px;
    border-radius: 999px;
    background: #ffffff;
    transition: transform 150ms var(--ease);
  }

  .switch.on .thumb {
    transform: translateX(20px);
  }

  .folder-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-canvas);
    flex-wrap: wrap;
  }

  .folder-copy {
    min-width: 0;
    flex: 1;
  }

  .folder-val {
    font-size: 12px;
    color: var(--text-secondary);
    word-break: break-all;
    margin-top: 2px;
  }

  .folder-btns {
    display: flex;
    gap: 6px;
  }

  .danger-row {
    border-top: 1px solid var(--border-subtle);
    padding-top: 12px;
    display: flex;
    justify-content: flex-start;
  }

  .confirm-wrap {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .confirm-text {
    font-size: 13px;
    color: var(--danger);
    font-weight: 550;
  }
</style>
