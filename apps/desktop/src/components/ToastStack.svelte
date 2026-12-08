<script lang="ts">
  import type { ToastItem } from '../lib/types';

  export let toasts: ToastItem[] = [];
  export let onDismiss: (id: number) => void;
</script>

<div class="toast-stack" aria-live="polite" aria-atomic="false">
  {#each toasts as toast (toast.id)}
    <div class="toast toast-{toast.tone}" role="status">
      <span class="toast-msg">{toast.message}</span>
      <button
        type="button"
        class="toast-close"
        aria-label="Dismiss notification"
        onclick={() => onDismiss(toast.id)}
      >
        ×
      </button>
    </div>
  {/each}
</div>

<style>
  .toast-stack {
    position: fixed;
    right: 20px;
    bottom: 20px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    z-index: 80;
    max-width: 360px;
    pointer-events: none;
  }

  .toast {
    pointer-events: auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 11px 14px;
    border-radius: 14px;
    background: var(--surface);
    border: 1px solid var(--line);
    box-shadow: 0 8px 28px rgba(0, 0, 0, 0.2);
    font-size: 14px;
    animation: slide-up 150ms var(--ease);
  }

  .toast-error {
    border-color: var(--danger);
  }

  .toast-success {
    border-color: var(--ok);
  }

  .toast-close {
    background: transparent;
    border: none;
    color: var(--text-3);
    font-size: 18px;
    line-height: 1;
    padding: 0 4px;
  }

  @media (max-width: 760px) {
    .toast-stack {
      right: 12px;
      left: 12px;
      top: calc(var(--safe-top) + 8px);
      bottom: auto;
      max-width: none;
    }
  }
</style>
