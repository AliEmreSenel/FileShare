<script lang="ts">
  import { avatarLook } from '../lib/avatar';

  export let name: string;
  export let seed: string = name;
  export let size = 40;
  export let online = false;
  /** How a transfer ended, shown as a badge. */
  export let badge: 'done' | 'failed' | null = null;

  $: initials =
    name
      .replace(/[^\p{L}\p{N}\s]/gu, ' ')
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .map((w) => w[0] ?? '')
      .join('')
      .toUpperCase() || '?';
  $: look = avatarLook(seed);
</script>

<span class="avatar" style="--size:{size}px; color:{look.ink}" aria-hidden="true">
  <svg class="shape" viewBox="0 0 100 100"><path d={look.path} fill={look.fill} /></svg>
  <span class="initials">{initials}</span>
  {#if badge}
    <span class="badge {badge}">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round" stroke-linejoin="round">
        {#if badge === 'done'}<path d="M19 7 10 17l-5-5" />{:else}<path d="M12 6v7M12 18v.01" />{/if}
      </svg>
    </span>
  {:else if online}
    <span class="dot"></span>
  {/if}
</span>

<style>
  .avatar {
    position: relative;
    display: inline-grid;
    place-items: center;
    width: var(--size);
    height: var(--size);
    flex-shrink: 0;
    font-family: var(--display);
    font-weight: 700;
    font-size: calc(var(--size) * 0.36);
    line-height: 1;
  }

  .shape {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    transition: transform 0.7s var(--spring);
  }

  :global(button:hover) .shape,
  :global(.over) .shape {
    transform: rotate(45deg) scale(1.05);
  }

  .initials {
    position: relative;
  }

  .dot,
  .badge {
    position: absolute;
    right: 0;
    bottom: 0;
    border-radius: 999px;
    border: 2.5px solid var(--surface);
  }

  .dot {
    width: max(13px, calc(var(--size) * 0.27));
    height: max(13px, calc(var(--size) * 0.27));
    background: var(--online);
  }

  .badge {
    right: -4px;
    bottom: -4px;
    display: grid;
    place-items: center;
    width: 21px;
    height: 21px;
    color: var(--surface);
    background: var(--ok);
  }

  .badge.failed {
    background: var(--danger);
  }

  .badge svg {
    width: 11px;
    height: 11px;
  }
</style>
