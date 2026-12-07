<script lang="ts">
  import { initialsFor, shortPeerId } from '../lib/format';
  import type { PeerEntry, PeerRecord } from '../lib/types';

  export let peers: PeerEntry[] = [];
  export let nearby: PeerRecord[] = [];
  export let onlinePeerIds: Set<string> = new Set();
  export let draggedOverPeerId: string | null = null;
  export let isDraggingFiles = false;
  export let onBigSend: () => void;
  export let onBigSendFolder: () => void;
  export let onSelectContact: (peer: PeerEntry) => void;
  export let onSendToPeer: (peerId: string) => void;
  export let onAddNearbyPeer: (rec: PeerRecord) => void;
  export let onOpenReceive: () => void;

  $: savedIds = new Set(peers.map((p) => p.peer).filter((id): id is string => Boolean(id)));
  $: nearbyOnly = nearby.filter((r) => !savedIds.has(r.peer));
  $: nearbyIds = new Set(nearby.map((r) => r.peer));
</script>

<div class="view-container">
  <header class="page-header">
    <div>
      <h1 class="page-title">Send &amp; Contacts</h1>
      <p class="page-subtitle">
        Drop files onto a person, or pick files to send privately end-to-end.
      </p>
    </div>
    <div class="header-actions">
      <button type="button" class="btn" onclick={onOpenReceive}>Receive with code</button>
    </div>
  </header>

  <section
    class="send-hero card"
    class:drag-active={isDraggingFiles && !draggedOverPeerId}
    aria-label="Send files"
  >
    <div class="hero-copy">
      <h2 class="hero-title">Share files or folders</h2>
      <p class="hero-sub">
        {#if isDraggingFiles}
          Drop onto any contact below to send directly, or drop here to choose a recipient.
        {:else}
          End-to-end encrypted directly between your devices. No file size cap.
        {/if}
      </p>
    </div>
    <div class="hero-buttons">
      <button type="button" class="btn btn-primary btn-lg" onclick={onBigSend}>
        Send files…
      </button>
      <button type="button" class="btn btn-lg" onclick={onBigSendFolder}>
        Send folder…
      </button>
    </div>
  </section>

  <section class="section-block" aria-labelledby="contacts-heading">
    <div class="section-head">
      <h2 id="contacts-heading" class="section-title">
        Devices &amp; Contacts
        <span class="count-chip">{peers.length}</span>
      </h2>
    </div>

    {#if peers.length === 0}
      <div class="card empty-card">
        <p class="empty-title">No saved devices or contacts yet</p>
        <p class="empty-desc">
          Pair with a one-time code, scan a QR URI in <strong>Receive</strong>, or send using a code.
        </p>
      </div>
    {:else}
      <div class="contact-grid">
        {#each peers as entry (entry.peer ?? entry.name)}
          {@const peerId = entry.peer ?? ''}
          {@const isOnline = onlinePeerIds.has(peerId) || nearbyIds.has(peerId)}
          {@const isDropTarget = draggedOverPeerId === peerId}
          <article
            class="card contact-card"
            class:drop-target={isDropTarget}
            data-peer-drop-id={peerId}
          >
            <button
              type="button"
              class="contact-main"
              onclick={() => onSelectContact(entry)}
              aria-label="Open details for {entry.name || shortPeerId(peerId)}"
            >
              <div class="avatar-wrap">
                <div class="avatar">{initialsFor(entry.name, peerId)}</div>
                <span
                  class="presence-dot"
                  class:online={isOnline}
                  title={isOnline ? 'Online / nearby' : 'Saved contact'}
                  aria-label={isOnline ? 'Online or nearby' : 'Offline'}
                ></span>
              </div>

              <div class="contact-info">
                <div class="contact-name-row">
                  <span class="contact-name">
                    {entry.name || shortPeerId(peerId)}
                  </span>
                  {#if entry.verified}
                    <span class="pill pill-success" title="Verified identity">Verified</span>
                  {/if}
                  {#if entry.auto_accept && entry.verified}
                    <span class="pill pill-accent" title="Auto-accept enabled">Auto</span>
                  {/if}
                </div>
                <div class="contact-meta mono">
                  {shortPeerId(peerId)}
                  {#if entry.handle}
                    · {entry.handle}
                  {/if}
                </div>
                {#if isDropTarget}
                  <div class="drop-hint">Drop to send to {entry.name || 'this device'}</div>
                {/if}
              </div>
            </button>

            {#if peerId}
              <div class="contact-actions">
                <button
                  type="button"
                  class="btn btn-sm"
                  onclick={() => onSendToPeer(peerId)}
                  aria-label="Send files to {entry.name || shortPeerId(peerId)}"
                >
                  Send
                </button>
              </div>
            {/if}
          </article>
        {/each}
      </div>
    {/if}
  </section>

  {#if nearbyOnly.length > 0}
    <section class="section-block" aria-labelledby="nearby-heading">
      <div class="section-head">
        <h2 id="nearby-heading" class="section-title">
          Nearby on network
          <span class="count-chip">{nearbyOnly.length}</span>
        </h2>
      </div>
      <div class="contact-grid">
        {#each nearbyOnly as rec (rec.peer)}
          {@const isDropTarget = draggedOverPeerId === rec.peer}
          <article
            class="card contact-card"
            class:drop-target={isDropTarget}
            data-peer-drop-id={rec.peer}
          >
            <div class="contact-main static">
              <div class="avatar-wrap">
                <div class="avatar nearby">{initialsFor(rec.name, rec.peer)}</div>
                <span class="presence-dot online" title="Nearby"></span>
              </div>
              <div class="contact-info">
                <div class="contact-name-row">
                  <span class="contact-name">{rec.name || shortPeerId(rec.peer)}</span>
                  <span class="pill pill-accent">Nearby</span>
                </div>
                <div class="contact-meta mono">{shortPeerId(rec.peer)}</div>
              </div>
            </div>
            <div class="contact-actions">
              <button
                type="button"
                class="btn btn-sm"
                onclick={() => onAddNearbyPeer(rec)}
              >
                Add
              </button>
              <button
                type="button"
                class="btn btn-primary btn-sm"
                onclick={() => onSendToPeer(rec.peer)}
              >
                Send
              </button>
            </div>
          </article>
        {/each}
      </div>
    </section>
  {/if}
</div>

<style>
  .header-actions {
    display: flex;
    gap: 8px;
  }

  .send-hero {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 20px;
    flex-wrap: wrap;
    background: linear-gradient(135deg, var(--bg-surface) 0%, var(--bg-canvas) 100%);
    transition: border-color 150ms var(--ease), box-shadow 150ms var(--ease);
  }

  .send-hero.drag-active {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-soft);
  }

  .hero-title {
    margin: 0;
    font-size: 17px;
    font-weight: 650;
  }

  .hero-sub {
    margin: 4px 0 0;
    color: var(--text-secondary);
    font-size: 13.5px;
  }

  .hero-buttons {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
  }

  .section-block {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .section-title {
    margin: 0;
    font-size: 15px;
    font-weight: 650;
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .count-chip {
    font-size: 12px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--bg-subtle);
    color: var(--text-secondary);
  }

  .contact-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 12px;
  }

  .contact-card {
    padding: 12px 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    transition: border-color 140ms var(--ease), box-shadow 140ms var(--ease), transform 140ms var(--ease);
  }

  .contact-card:hover {
    border-color: var(--border-strong);
  }

  .contact-card.drop-target {
    border-color: var(--accent);
    background: var(--accent-soft);
    box-shadow: 0 0 0 3px var(--accent-soft);
    transform: translateY(-1px);
  }

  .contact-main {
    display: flex;
    align-items: center;
    gap: 12px;
    flex: 1;
    min-width: 0;
    background: transparent;
    border: none;
    padding: 2px;
    text-align: left;
  }

  .contact-main.static {
    cursor: default;
  }

  .avatar-wrap {
    position: relative;
    flex-shrink: 0;
  }

  .avatar {
    width: 42px;
    height: 42px;
    border-radius: 999px;
    background: var(--bg-subtle);
    color: var(--text-primary);
    font-weight: 650;
    font-size: 14px;
    display: flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--border-subtle);
  }

  .avatar.nearby {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .presence-dot {
    position: absolute;
    right: -1px;
    bottom: -1px;
    width: 11px;
    height: 11px;
    border-radius: 999px;
    background: var(--text-muted);
    border: 2px solid var(--bg-surface);
  }

  .presence-dot.online {
    background: var(--success);
  }

  .contact-info {
    min-width: 0;
    flex: 1;
  }

  .contact-name-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .contact-name {
    font-weight: 600;
    font-size: 14px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .contact-meta {
    font-size: 12px;
    color: var(--text-muted);
    margin-top: 2px;
  }

  .drop-hint {
    margin-top: 4px;
    font-size: 12px;
    font-weight: 600;
    color: var(--accent);
  }

  .contact-actions {
    display: flex;
    gap: 6px;
    flex-shrink: 0;
  }

  .empty-card {
    text-align: center;
    padding: 32px 20px;
  }

  .empty-title {
    margin: 0;
    font-weight: 600;
    font-size: 15px;
  }

  .empty-desc {
    margin: 6px 0 0;
    color: var(--text-secondary);
    font-size: 13.5px;
  }
</style>
