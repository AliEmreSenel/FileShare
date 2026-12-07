<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { CodeWithQr, QrPayload } from '../lib/types';

  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onPeerAdded: (peerId: string) => Promise<void>;

  let activeCode: CodeWithQr | null = null;
  let myQrPayload: QrPayload | null = null;
  let loadingCode = false;
  let showMyQr = false;
  let ttlSecs = 600;

  let importInput = '';
  let importing = false;

  async function generateCode() {
    loadingCode = true;
    try {
      activeCode = await api.createCode(ttlSecs);
    } catch (e) {
      onNotify('error', `Could not create pairing code: ${String(e)}`);
    } finally {
      loadingCode = false;
    }
  }

  async function loadMyQr() {
    try {
      myQrPayload = await api.myQr();
    } catch (e) {
      onNotify('error', `Could not load device QR: ${String(e)}`);
    }
  }

  async function copyText(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      onNotify('success', `${label} copied to clipboard.`);
    } catch {
      onNotify('error', 'Clipboard access is unavailable.');
    }
  }

  async function handleImport(event: SubmitEvent) {
    event.preventDefault();
    const raw = importInput.trim();
    if (!raw) return;
    importing = true;
    try {
      const peerId = raw.startsWith('fileshare://')
        ? await api.importQr(raw)
        : await api.pairCode(raw);
      importInput = '';
      onNotify('success', `Paired with contact ${peerId.slice(0, 10)}…`);
      await onPeerAdded(peerId);
    } catch (e) {
      onNotify('error', `Could not pair or import: ${String(e)}`);
    } finally {
      importing = false;
    }
  }

  onMount(() => {
    void generateCode();
    void loadMyQr();
  });
</script>

<div class="view-container">
  <header class="page-header">
    <div>
      <h1 class="page-title">Receive &amp; Pair</h1>
      <p class="page-subtitle">
        Share a one-time PAKE code or QR to receive securely, or add a contact by code/URI.
      </p>
    </div>
  </header>

  <div class="receive-grid">
    <section class="card receive-card" aria-labelledby="your-code-heading">
      <div class="card-head">
        <div>
          <h2 id="your-code-heading" class="card-title">Your code</h2>
          <p class="card-sub">Give this code or QR to someone sending you files.</p>
        </div>
        <select
          class="select ttl-select"
          aria-label="Code expiration"
          bind:value={ttlSecs}
          onchange={generateCode}
        >
          <option value={300}>5 min</option>
          <option value={600}>10 min</option>
          <option value={1800}>30 min</option>
          <option value={3600}>1 hour</option>
        </select>
      </div>

      {#if loadingCode && !activeCode}
        <div class="qr-placeholder">Generating code…</div>
      {:else if activeCode}
        <div class="code-display">
          <div class="code-pill mono">{activeCode.code}</div>
          <div class="code-actions">
            <button
              type="button"
              class="btn btn-sm"
              onclick={() => copyText(activeCode!.code, 'Pairing code')}
            >
              Copy code
            </button>
            <button
              type="button"
              class="btn btn-sm"
              onclick={() => copyText(activeCode!.qr_uri, 'Share URI')}
            >
              Copy URI
            </button>
            <button
              type="button"
              class="btn btn-sm"
              disabled={loadingCode}
              onclick={generateCode}
            >
              {loadingCode ? 'Refreshing…' : 'New code'}
            </button>
          </div>
        </div>

        <div class="qr-box" aria-label="QR code for pairing">
          {@html activeCode.qr_svg}
        </div>
      {/if}
    </section>

    <section class="card receive-card" aria-labelledby="add-contact-heading">
      <div>
        <h2 id="add-contact-heading" class="card-title">Add contact by QR / code</h2>
        <p class="card-sub">
          Paste a <span class="mono">fileshare://</span> QR URI or a PAKE code like
          <span class="mono">4721-violet-otter-tango</span>.
        </p>
      </div>

      <form class="import-form" onsubmit={handleImport}>
        <label class="sr-only" for="qr-code-input">QR URI or pairing code</label>
        <input
          id="qr-code-input"
          class="input mono"
          type="text"
          placeholder="fileshare://peer/... or 4721-violet-otter-tango"
          bind:value={importInput}
          disabled={importing}
        />
        <button
          type="submit"
          class="btn btn-primary"
          disabled={importing || !importInput.trim()}
        >
          {importing ? 'Pairing…' : 'Add & Pair'}
        </button>
      </form>

      <div class="divider"></div>

      <div class="my-qr-section">
        <div class="my-qr-head">
          <div>
            <h3 class="sub-title">My permanent device QR</h3>
            <p class="card-sub">Lets a trusted contact pin your public identity directly.</p>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => (showMyQr = !showMyQr)}
            aria-expanded={showMyQr}
          >
            {showMyQr ? 'Hide' : 'Show QR'}
          </button>
        </div>

        {#if showMyQr && myQrPayload}
          <div class="qr-box compact" aria-label="Permanent device QR code">
            {@html myQrPayload.svg}
          </div>
          <div class="uri-row">
            <input
              type="text"
              class="input mono uri-input"
              readonly
              aria-label="My device URI"
              value={myQrPayload.uri}
            />
            <button
              type="button"
              class="btn btn-sm"
              onclick={() => copyText(myQrPayload!.uri, 'Device QR URI')}
            >
              Copy
            </button>
          </div>
        {/if}
      </div>
    </section>
  </div>
</div>

<style>
  .receive-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(310px, 1fr));
    gap: 18px;
    align-items: start;
  }

  .receive-card {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .card-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .card-title {
    margin: 0;
    font-size: 16px;
    font-weight: 650;
  }

  .sub-title {
    margin: 0;
    font-size: 14.5px;
    font-weight: 600;
  }

  .card-sub {
    margin: 3px 0 0;
    font-size: 13px;
    color: var(--text-secondary);
  }

  .ttl-select {
    width: auto;
    font-size: 12.5px;
    padding: 6px 10px;
  }

  .code-display {
    display: flex;
    flex-direction: column;
    gap: 10px;
    align-items: stretch;
  }

  .code-pill {
    text-align: center;
    font-size: 18px;
    font-weight: 650;
    letter-spacing: 0.02em;
    padding: 12px 14px;
    border-radius: var(--radius-md);
    background: var(--bg-canvas);
    border: 1px solid var(--border-subtle);
    user-select: all;
  }

  .code-actions {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }

  .qr-box {
    align-self: center;
    padding: 12px;
    border-radius: var(--radius-md);
    background: #ffffff;
    border: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: center;
    max-width: 240px;
  }

  .qr-box.compact {
    max-width: 196px;
  }

  .qr-box :global(svg) {
    width: 100%;
    height: auto;
    display: block;
  }

  .qr-placeholder {
    padding: 40px 20px;
    text-align: center;
    color: var(--text-muted);
  }

  .import-form {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .divider {
    height: 1px;
    background: var(--border-subtle);
  }

  .my-qr-section {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .my-qr-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .uri-row {
    display: flex;
    gap: 8px;
  }

  .uri-input {
    font-size: 12px;
  }

  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
  }
</style>
