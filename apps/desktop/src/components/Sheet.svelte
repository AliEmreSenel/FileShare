<script lang="ts">
  import Icon from './Icon.svelte';

  export let title: string;
  export let onClose: () => void;
  /** Show a back arrow instead of the close button. */
  export let onBack: (() => void) | null = null;

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape') onClose();
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="backdrop" role="presentation" onclick={onClose}></div>
<div class="sheet" role="dialog" aria-modal="true" aria-label={title}>
  <header>
    {#if onBack}
      <button type="button" class="icon-btn" aria-label="Back" onclick={onBack}>
        <Icon name="back" />
      </button>
    {:else}
      <span class="spacer"></span>
    {/if}
    <h2>{title}</h2>
    <button type="button" class="icon-btn" aria-label="Close" onclick={onClose}>
      <Icon name="close" />
    </button>
  </header>
  <div class="body">
    <slot />
  </div>
  {#if $$slots.footer}
    <footer>
      <slot name="footer" />
    </footer>
  {/if}
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.35);
    z-index: 40;
    animation: fade 0.18s var(--ease);
  }

  .sheet {
    position: fixed;
    z-index: 41;
    left: 50%;
    bottom: 0;
    transform: translateX(-50%);
    width: min(560px, 100%);
    max-height: calc(100% - var(--safe-top) - 24px);
    display: flex;
    flex-direction: column;
    background: var(--bg);
    border-radius: 18px 18px 0 0;
    box-shadow: 0 -8px 40px rgba(0, 0, 0, 0.25);
    animation: rise 0.22s var(--ease);
  }

  @media (min-width: 700px) and (min-height: 560px) {
    .sheet {
      bottom: auto;
      top: 50%;
      transform: translate(-50%, -50%);
      border-radius: 18px;
      max-height: min(760px, calc(100% - 48px));
      animation: pop 0.18s var(--ease);
    }
  }

  header {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 10px 6px;
  }

  .spacer {
    width: 36px;
  }

  h2 {
    flex: 1;
    text-align: center;
    font-size: 17px;
    font-weight: 600;
  }

  .body {
    overflow-y: auto;
    padding: 4px 16px 16px;
    padding-left: max(16px, var(--safe-left));
    padding-right: max(16px, var(--safe-right));
    -webkit-overflow-scrolling: touch;
  }

  footer {
    padding: 10px 16px calc(12px + var(--safe-bottom));
    padding-left: max(16px, var(--safe-left));
    padding-right: max(16px, var(--safe-right));
    border-top: 1px solid var(--line);
  }

  @keyframes fade {
    from {
      opacity: 0;
    }
  }

  @keyframes rise {
    from {
      transform: translate(-50%, 40px);
      opacity: 0;
    }
  }

  @keyframes pop {
    from {
      transform: translate(-50%, -48%) scale(0.98);
      opacity: 0;
    }
  }
</style>
