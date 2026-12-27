<script lang="ts">
  // One thing that's going on: with whom, how far it is, and what can be done.
  import type { Snippet } from 'svelte';
  import Avatar from './Avatar.svelte';
  import Confetti from './Confetti.svelte';

  export let name: string;
  /** What the picture is made from. */
  export let seed: string;
  export let badge: 'done' | 'failed' | null = null;
  /** Someone waits for an answer. */
  export let attention = false;
  /** It just finished in front of you. */
  export let celebrate = false;
  /** How much is done, while it's going. */
  export let pct: number | null = null;
  export let paused = false;
  /** Files are read, not sent. */
  export let hashing = false;
  export let bad = false;
  export let line: string;
  export let onOpen: () => void;
  /** Whether what's in it shows below. Null if nothing is. */
  export let expanded: boolean | null = null;
  export let title: Snippet;
  export let actions: Snippet;
</script>

<div class="row" class:attention>
  {#if celebrate}<Confetti />{/if}
  <button type="button" class="tap" aria-expanded={expanded} onclick={onOpen}>
    <Avatar {name} {seed} size={46} {badge} />
    <span class="main">
      <span class="head">
        <span class="title">{@render title()}</span>
        {#if pct !== null}<span class="pct">{Math.floor(pct)}%</span>{/if}
      </span>
      <span class="sub" class:bad>{line}</span>
      {#if pct !== null}
        <span class="bar" class:hashing><span style="width:{pct}%" class:paused></span></span>
      {/if}
    </span>
  </button>

  <span class="actions">{@render actions()}</span>
</div>

<style>
  .row {
    display: flex;
    align-items: center;
    position: relative;
    gap: 8px;
    padding: 8px 12px 8px 0;
    border-radius: var(--radius);
    background: var(--surface);
    box-shadow: var(--shadow);
  }

  /* Someone is waiting for an answer: the one row that should pull the eye. */
  .row.attention {
    box-shadow: inset 0 0 0 2.5px var(--pop);
  }

  .head {
    display: flex;
    align-items: baseline;
    gap: 10px;
  }

  .head .title {
    flex: 1;
    min-width: 0;
  }

  .pct {
    font-family: var(--display);
    font-weight: 700;
    font-size: 17px;
    font-variant-numeric: tabular-nums;
    color: var(--accent);
  }

  .tap {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 6px 0 6px 15px;
    border: none;
    background: transparent;
    text-align: left;
  }

  .main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .title {
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* An offer is a question: show all of it. */
  .attention .sub {
    white-space: normal;
    overflow-wrap: anywhere;
    text-wrap: balance;
  }

  .title :global(.via) {
    margin-left: 0.3em;
    font-weight: 400;
    font-size: 12px;
    color: var(--text-2);
  }

  .sub {
    font-size: 13px;
    color: var(--text-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .sub.bad {
    color: var(--danger);
  }

  .bar {
    margin-top: 6px;
    height: 9px;
    border-radius: 999px;
    background: var(--surface-2);
    overflow: hidden;
  }

  .bar span {
    display: block;
    height: 100%;
    background: var(--accent);
    border-radius: 999px;
    transition: width 0.3s linear;
  }

  .bar span.paused {
    background: var(--warn);
  }

  /* Hashing, not sending: striped so it doesn't read as transfer progress. */
  .bar.hashing span {
    background: repeating-linear-gradient(
      -45deg,
      var(--accent) 0 6px,
      color-mix(in srgb, var(--accent) 55%, transparent) 6px 12px
    );
  }

  .actions {
    display: flex;
    gap: 6px;
    flex-shrink: 0;
  }

  .actions :global(.btn) {
    min-height: 34px;
    padding: 0 14px;
    font-size: 14px;
  }

  /* With whom, and why it stands still, have to be legible. */
  @media (max-width: 480px) {
    .title,
    .row:not(.attention) .sub {
      display: -webkit-box;
      -webkit-box-orient: vertical;
      -webkit-line-clamp: 2;
      line-clamp: 2;
      white-space: normal;
      overflow-wrap: anywhere;
    }
  }

  @media (max-width: 420px) {
    .attention {
      flex-wrap: wrap;
    }

    .attention .actions {
      width: 100%;
      padding-left: 75px;
    }

    .attention .actions :global(.btn) {
      flex: 1;
    }
  }
</style>
