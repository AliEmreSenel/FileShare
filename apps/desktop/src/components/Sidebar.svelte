<script lang="ts">
  import BrandMark from './BrandMark.svelte';
  import type { GuiStatus, ViewTab } from '../lib/types';

  export let activeTab: ViewTab;
  export let status: GuiStatus | null;
  export let activeTransferCount = 0;
  export let pendingOfferCount = 0;
  export let onNavigate: (tab: ViewTab) => void;
  export let onStartSend: () => void;

  const navItems: { id: ViewTab; label: string }[] = [
    { id: 'home', label: 'Home' },
    { id: 'receive', label: 'Receive' },
    { id: 'transfers', label: 'Transfers' },
    { id: 'settings', label: 'Settings' },
  ];
</script>

<aside class="sidebar" aria-label="Primary navigation">
  <div class="brand-row">
    <BrandMark size={30} />
    <div class="brand-text">
      <span class="brand-name">FileShare</span>
      <span class="brand-mode">
        {#if status}
          {status.mode === 'daemon' ? 'Daemon' : 'Embedded'}
        {:else}
          Connecting…
        {/if}
      </span>
    </div>
  </div>

  <button type="button" class="btn btn-primary send-cta" onclick={onStartSend}>
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true">
      <path d="M12 19V5M5 12l7-7 7 7" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
    Send files
  </button>

  <nav class="nav-list" aria-label="Sections">
    {#each navItems as item}
      <button
        type="button"
        class="nav-item"
        class:active={activeTab === item.id}
        aria-current={activeTab === item.id ? 'page' : undefined}
        onclick={() => onNavigate(item.id)}
      >
        <span class="nav-label">{item.label}</span>
        {#if item.id === 'transfers' && (pendingOfferCount > 0 || activeTransferCount > 0)}
          <span class="nav-badge" class:urgent={pendingOfferCount > 0}>
            {pendingOfferCount > 0 ? pendingOfferCount : activeTransferCount}
          </span>
        {/if}
      </button>
    {/each}
  </nav>

  {#if status}
    <div class="self-card">
      <div class="self-name">{status.name || 'Unnamed device'}</div>
      <div class="self-fp mono">{status.fingerprint}</div>
    </div>
  {/if}
</aside>

<style>
  .sidebar {
    background: var(--bg-surface);
    border-right: 1px solid var(--border-subtle);
    padding: 20px 14px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }

  .brand-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 2px 6px;
  }

  .brand-text {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .brand-name {
    font-size: 16px;
    font-weight: 650;
    letter-spacing: -0.02em;
    line-height: 1.2;
  }

  .brand-mode {
    font-size: 11.5px;
    color: var(--text-muted);
  }

  .send-cta {
    width: 100%;
    padding: 10px 14px;
    font-weight: 600;
  }

  .nav-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    flex: 1;
  }

  .nav-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    padding: 9px 12px;
    border: none;
    border-radius: var(--radius-md);
    background: transparent;
    color: var(--text-secondary);
    font-weight: 550;
    text-align: left;
    transition: background-color 140ms var(--ease), color 140ms var(--ease);
  }

  .nav-item:hover {
    background: var(--bg-subtle);
    color: var(--text-primary);
  }

  .nav-item.active {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .nav-badge {
    min-width: 20px;
    height: 20px;
    padding: 0 6px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 650;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: var(--bg-subtle);
    color: var(--text-primary);
  }

  .nav-badge.urgent {
    background: var(--warning-soft);
    color: var(--warning);
  }

  .self-card {
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--bg-canvas);
    border: 1px solid var(--border-subtle);
  }

  .self-name {
    font-size: 13px;
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .self-fp {
    margin-top: 2px;
    font-size: 11px;
    color: var(--text-muted);
    word-break: break-all;
  }

  @media (max-width: 760px) {
    .sidebar {
      border-right: none;
      border-bottom: 1px solid var(--border-subtle);
      /* Clear the phone status bar / notch (viewport-fit=cover). */
      padding: calc(12px + env(safe-area-inset-top, 0px)) calc(16px + env(safe-area-inset-right, 0px)) 12px
        calc(16px + env(safe-area-inset-left, 0px));
      flex-direction: row;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }

    .nav-list,
    .self-card {
      display: none;
    }

    .send-cta {
      width: auto;
      padding: 8px 14px;
    }
  }
</style>
