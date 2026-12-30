<script lang="ts">
  import { onMount, tick, type Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { steady } from '../lib/page';

  export let title: string;
  export let onClose: () => void;
  /** Show a back arrow instead of the close button. */
  export let onBack: (() => void) | null = null;
  export let footer: Snippet | null = null;
  export let children: Snippet;

  let sheet: HTMLElement;
  // For who can't see it open. The rest of the page is out of reach meanwhile
  // (App.svelte), and gets the focus back.
  const hold = () => {
    if (sheet && !sheet.contains(document.activeElement)) sheet.focus();
  };
  onMount(hold);
  // What was pressed may be gone with what it was on.
  $: void (title, tick().then(hold));

  function onKey(e: KeyboardEvent) {
    // While writing Japanese, say, it takes the suggestions away.
    if (e.key === 'Escape' && !e.isComposing && e.keyCode !== 229) onClose();
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="backdrop" role="presentation" onclick={onClose} use:steady></div>
<div class="sheet" role="dialog" aria-modal="true" aria-label={title} tabindex="-1" bind:this={sheet} use:steady>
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
    {@render children()}
  </div>
  {#if footer}
    <footer>{@render footer()}</footer>
  {/if}
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(8, 14, 40, 0.5);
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
    border-radius: 28px 28px 0 0;
    box-shadow: 0 -8px 40px rgba(8, 14, 40, 0.28);
    animation: rise 0.3s var(--ease);
    outline: none;
  }

  @media (min-width: 700px) and (min-height: 560px) {
    .sheet {
      bottom: auto;
      top: 50%;
      transform: translate(-50%, -50%);
      border-radius: 28px;
      max-height: min(760px, calc(100% - 48px));
      animation: pop 0.28s var(--ease);
    }
  }

  header {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 14px 14px 8px;
  }

  .spacer {
    width: 36px;
  }

  h2 {
    flex: 1;
    text-align: center;
    font-size: 20px;
    font-weight: 700;
  }

  .body {
    overflow-y: auto;
    padding: 4px 16px 16px;
    padding-left: max(16px, var(--safe-left));
    padding-right: max(16px, var(--safe-right));
    -webkit-overflow-scrolling: touch;
  }

  /* Leading icons of menu rows. */
  .body :global(.cell > svg:first-child) {
    color: var(--accent);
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
      transform: translate(-50%, -48%) scale(0.95);
      opacity: 0;
    }
  }
</style>
