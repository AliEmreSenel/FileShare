<script lang="ts">
  export let name: string;
  export let seed: string = name;
  export let size = 40;
  export let online = false;

  const hues = [8, 28, 145, 175, 205, 230, 262, 290, 330];

  $: initials =
    name
      .replace(/[^\p{L}\p{N}\s]/gu, ' ')
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .map((w) => w[0] ?? '')
      .join('')
      .toUpperCase() || '?';
  $: hue = hues[[...seed].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7) % hues.length];
</script>

<span
  class="avatar"
  style="--size:{size}px; --hue:{hue}"
  aria-hidden="true"
>
  {initials}
  {#if online}<span class="dot"></span>{/if}
</span>

<style>
  .avatar {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: var(--size);
    height: var(--size);
    border-radius: 999px;
    flex-shrink: 0;
    font-weight: 600;
    font-size: calc(var(--size) * 0.38);
    color: hsl(var(--hue) 60% 30%);
    background: hsl(var(--hue) 70% 88%);
  }

  @media (prefers-color-scheme: dark) {
    .avatar {
      color: hsl(var(--hue) 70% 85%);
      background: hsl(var(--hue) 35% 28%);
    }
  }

  .dot {
    position: absolute;
    right: 0;
    bottom: 0;
    width: 11px;
    height: 11px;
    border-radius: 999px;
    background: var(--ok);
    border: 2px solid var(--surface);
  }
</style>
