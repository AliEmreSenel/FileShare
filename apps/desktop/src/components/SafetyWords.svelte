<script lang="ts">
  // Whether it's really them: both devices show the same words if so.
  import Icon from './Icon.svelte';
  import { api } from '../lib/api';
  import { splitSasWords } from '../lib/format';

  export let peer: string;
  export let verified: boolean;
  /** Which of their devices that is, if they have several. */
  export let of: string | null = null;
  export let onSet: (verified: boolean) => void;

  /** Also once it's verified: they may still have to look. */
  let shown = false;
  let words: string[] = [];
  api.peerSas(peer).then((is) => (words = splitSasWords(is)), () => {});
</script>

{#snippet list()}<div class="words">{#each words as w}<span>{w}</span>{/each}</div>{/snippet}

{#if verified}
  <button type="button" class="verified" onclick={() => (shown = !shown)} aria-expanded={shown}>
    <Icon name="shield" size={16} /> {of ? `${of}: verified` : 'Verified'} · {shown ? 'hide' : 'show'} the safety words
  </button>
  {#if shown}
    <div class="group sas">
      <p class="muted">You said that these are also on your page in their list of people.</p>
      {@render list()}
      <button type="button" class="btn plain" onclick={() => onSet(false)}>They don’t match</button>
    </div>
  {/if}
{:else if words.length > 0}
  <h3 class="group-title">Safety check{of ? ` of ${of}` : ''}</h3>
  <div class="group sas">
    <p class="muted">Compare these words with the ones on your page in their list of people. If they match, nobody is in between.</p>
    {@render list()}
    <button type="button" class="btn plain" onclick={() => onSet(true)}>They match</button>
  </div>
{/if}

<style>
  .sas {
    padding: 12px 16px 6px;
  }

  .sas p {
    font-size: 14px;
  }

  .words {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 10px 0 4px;
  }

  .words span {
    padding: 4px 10px;
    border-radius: 8px;
    background: var(--surface-2);
    font-weight: 600;
  }

  .verified {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    width: 100%;
    padding: 0;
    border: none;
    background: none;
    color: var(--ok);
    font-weight: 600;
    margin: 6px 0 10px;
  }
</style>
