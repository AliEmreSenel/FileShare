<script lang="ts">
  import {
    computeEtaSeconds,
    formatBytes,
    formatEta,
    formatSpeed,
    getStatusInfo,
    shortPeerId,
    summarizeTransferPaths,
  } from '../lib/format';
  import type { SpeedSample, TransferSummary } from '../lib/types';

  export let transfers: TransferSummary[] = [];
  export let speeds: Record<string, SpeedSample> = {};
  export let onOpenOffer: (t: TransferSummary) => void;
  export let onPause: (id: string) => void;
  export let onResume: (id: string) => void;
  export let onCancel: (id: string) => void;
  export let onRetry: (id: string) => void;
  export let onRemove: (id: string) => void;

  let filter: 'all' | 'active' | 'history' = 'all';
  let expandedIds = new Set<string>();

  function toggleExpand(id: string) {
    const next = new Set(expandedIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    expandedIds = next;
  }

  $: sorted = [...transfers].sort((a, b) => b.created_at - a.created_at);
  $: filtered = sorted.filter((t) => {
    const info = getStatusInfo(t.status, t.paused_local, t.paused_remote);
    if (filter === 'active') return !info.isTerminal;
    if (filter === 'history') return info.isTerminal;
    return true;
  });
  $: historyItems = sorted.filter((t) => getStatusInfo(t.status, t.paused_local, t.paused_remote).isTerminal);

  async function clearHistory() {
    for (const item of historyItems) {
      onRemove(item.id);
    }
  }
</script>

<div class="view-container">
  <header class="page-header">
    <div>
      <h1 class="page-title">Transfers</h1>
      <p class="page-subtitle">
        Live progress, direct or relayed path status, and completed history.
      </p>
    </div>

    <div class="filter-row">
      <div class="segmented" role="tablist" aria-label="Transfer filter">
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'all'}
          class="seg-btn"
          class:active={filter === 'all'}
          onclick={() => (filter = 'all')}
        >
          All ({transfers.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'active'}
          class="seg-btn"
          class:active={filter === 'active'}
          onclick={() => (filter = 'active')}
        >
          Active ({transfers.length - historyItems.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={filter === 'history'}
          class="seg-btn"
          class:active={filter === 'history'}
          onclick={() => (filter = 'history')}
        >
          History ({historyItems.length})
        </button>
      </div>

      {#if historyItems.length > 0 && filter !== 'active'}
        <button type="button" class="btn btn-sm" onclick={clearHistory}>
          Clear history
        </button>
      {/if}
    </div>
  </header>

  {#if filtered.length === 0}
    <div class="card empty-card">
      <p class="empty-title">No transfers to show</p>
      <p class="empty-desc">
        Transfers you send or receive appear here with real-time progress and history.
      </p>
    </div>
  {:else}
    <div class="transfer-list">
      {#each filtered as t (t.id)}
        {@const statusInfo = getStatusInfo(t.status, t.paused_local, t.paused_remote)}
        {@const pathBadge = summarizeTransferPaths(t.paths)}
        {@const pct = t.bytes_total > 0 ? Math.min(100, (t.bytes_done / t.bytes_total) * 100) : t.status === 'Completed' ? 100 : 0}
        {@const speedSample = speeds[t.id]}
        {@const speedVal = t.status === 'Active' && !statusInfo.isPaused ? (speedSample?.bytesPerSec ?? 0) : 0}
        {@const etaSecs = t.status === 'Active' && !statusInfo.isPaused ? computeEtaSeconds(t.bytes_done, t.bytes_total, speedVal) : null}
        {@const isExpanded = expandedIds.has(t.id)}

        <article class="card transfer-card">
          <div class="tx-top">
            <div class="tx-peer">
              <span class="dir-icon" title={t.role === 'Sender' ? 'Sending' : 'Receiving'}>
                {t.role === 'Sender' ? '↑' : '↓'}
              </span>
              <div class="tx-titles">
                <div class="tx-name-row">
                  <span class="tx-peer-name">{t.peer_name || shortPeerId(t.peer)}</span>
                  <span class="pill pill-{statusInfo.tone}">{statusInfo.label}</span>
                  <span
                    class="pill"
                    class:pill-success={pathBadge.kind === 'direct'}
                    class:pill-accent={pathBadge.kind === 'multipath'}
                    class:pill-warning={pathBadge.kind === 'relayed'}
                    title={pathBadge.detail}
                  >
                    {pathBadge.label}
                  </span>
                </div>
                <div class="tx-meta">
                  <span>{t.files.length} file{t.files.length === 1 ? '' : 's'}</span>
                  <span>·</span>
                  <span class="mono">{formatBytes(t.bytes_done)} / {formatBytes(t.bytes_total)}</span>
                  {#if t.status === 'Active' && !statusInfo.isPaused}
                    <span>·</span>
                    <span class="mono">{formatSpeed(speedVal)}</span>
                    <span>·</span>
                    <span class="mono">ETA {formatEta(etaSecs)}</span>
                  {/if}
                </div>
              </div>
            </div>

            <div class="tx-actions">
              {#if t.status === 'AwaitingDecision'}
                <button type="button" class="btn btn-primary btn-sm" onclick={() => onOpenOffer(t)}>
                  Review offer
                </button>
              {/if}
              {#if !statusInfo.isTerminal && t.status !== 'AwaitingDecision'}
                {#if t.paused_local}
                  <button type="button" class="btn btn-sm" onclick={() => onResume(t.id)}>
                    Resume
                  </button>
                {:else}
                  <button type="button" class="btn btn-sm" onclick={() => onPause(t.id)}>
                    Pause
                  </button>
                {/if}
                <button type="button" class="btn btn-danger btn-sm" onclick={() => onCancel(t.id)}>
                  Cancel
                </button>
              {/if}
              {#if typeof t.status === 'object' && ('Failed' in t.status || 'Cancelled' in t.status)}
                <button type="button" class="btn btn-sm" onclick={() => onRetry(t.id)}>
                  Retry
                </button>
              {/if}
              {#if statusInfo.isTerminal}
                <button type="button" class="btn btn-ghost btn-sm" onclick={() => onRemove(t.id)}>
                  Remove
                </button>
              {/if}
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                aria-expanded={isExpanded}
                onclick={() => toggleExpand(t.id)}
              >
                {isExpanded ? 'Hide' : 'Files'}
              </button>
            </div>
          </div>

          {#if !statusInfo.isTerminal || t.status === 'Completed'}
            <div class="progress-track" role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100}>
              <div
                class="progress-fill"
                class:complete={t.status === 'Completed'}
                style="width: {pct.toFixed(1)}%"
              ></div>
            </div>
          {/if}

          {#if statusInfo.reason}
            <p class="tx-reason">{statusInfo.reason}</p>
          {/if}

          {#if t.message}
            <p class="tx-message">"{t.message}"</p>
          {/if}

          {#if isExpanded}
            <div class="tx-files">
              {#if t.dest_dir}
                <div class="tx-dest">
                  Destination: <span class="mono">{t.dest_dir}</span>
                </div>
              {/if}
              <ul class="file-mini-list">
                {#each t.files as f (f.index)}
                  <li class="file-mini-item">
                    <span class="mono file-mini-path">{f.path}</span>
                    <span class="mono file-mini-size">
                      {formatBytes(f.size)}
                      {#if f.complete}
                        · Done
                      {:else if !f.accepted && t.status === 'Active'}
                        · Skipped
                      {/if}
                    </span>
                  </li>
                {/each}
              </ul>
            </div>
          {/if}
        </article>
      {/each}
    </div>
  {/if}
</div>

<style>
  .filter-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .segmented {
    display: inline-flex;
    padding: 3px;
    border-radius: var(--radius-md);
    background: var(--bg-subtle);
    border: 1px solid var(--border-subtle);
  }

  .seg-btn {
    border: none;
    background: transparent;
    padding: 6px 12px;
    border-radius: var(--radius-sm);
    font-size: 13px;
    font-weight: 550;
    color: var(--text-secondary);
  }

  .seg-btn.active {
    background: var(--bg-surface);
    color: var(--text-primary);
    box-shadow: var(--shadow-sm);
  }

  .transfer-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .transfer-card {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 16px 18px;
  }

  .tx-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
  }

  .tx-peer {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }

  .dir-icon {
    width: 34px;
    height: 34px;
    border-radius: 999px;
    background: var(--bg-subtle);
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 700;
    flex-shrink: 0;
  }

  .tx-titles {
    min-width: 0;
  }

  .tx-name-row {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }

  .tx-peer-name {
    font-weight: 650;
    font-size: 14.5px;
  }

  .tx-meta {
    margin-top: 3px;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .tx-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .progress-track {
    height: 7px;
    border-radius: 999px;
    background: var(--bg-subtle);
    overflow: hidden;
  }

  .progress-fill {
    height: 100%;
    border-radius: 999px;
    background: var(--accent);
    transition: width 220ms var(--ease);
  }

  .progress-fill.complete {
    background: var(--success);
  }

  .tx-reason {
    margin: 0;
    font-size: 12.5px;
    color: var(--danger);
  }

  .tx-message {
    margin: 0;
    font-size: 13px;
    color: var(--text-secondary);
    font-style: italic;
  }

  .tx-files {
    border-top: 1px solid var(--border-subtle);
    padding-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .tx-dest {
    font-size: 12px;
    color: var(--text-secondary);
    word-break: break-all;
  }

  .file-mini-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .file-mini-item {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    font-size: 12.5px;
  }

  .file-mini-path {
    word-break: break-all;
  }

  .file-mini-size {
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .empty-card {
    text-align: center;
    padding: 32px 20px;
  }

  .empty-title {
    margin: 0;
    font-weight: 600;
  }

  .empty-desc {
    margin: 6px 0 0;
    color: var(--text-secondary);
    font-size: 13.5px;
  }
</style>
