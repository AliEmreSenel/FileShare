<script lang="ts">
  // A small burst of paper when a transfer lands. Purely decorative.
  const colors = ['var(--pop)', 'var(--accent)', 'var(--ok)', '#ff6b4a', '#ff8fc0'];
  const bits = Array.from({ length: 22 }, (_, i) => {
    const angle = (i / 22) * Math.PI * 2 + Math.random() * 0.4;
    const reach = 50 + Math.random() * 90;
    return {
      x: Math.cos(angle) * reach * 1.5,
      y: Math.sin(angle) * reach * 0.6 - 24,
      r: Math.random() * 540 - 270,
      c: colors[i % colors.length],
      d: Math.random() * 90,
    };
  });
</script>

<span class="burst" aria-hidden="true">
  {#each bits as b}
    <i style="--x:{b.x}px;--y:{b.y}px;--r:{b.r}deg;background:{b.c};animation-delay:{b.d}ms"></i>
  {/each}
</span>

<style>
  .burst {
    position: absolute;
    left: 38px;
    top: 50%;
    pointer-events: none;
    z-index: 5;
  }

  i {
    position: absolute;
    width: 7px;
    height: 10px;
    border-radius: 2px;
    opacity: 0;
    animation: fly 1s cubic-bezier(0.15, 0.7, 0.3, 1) both;
  }

  @keyframes fly {
    0% {
      opacity: 1;
      transform: translate(0, 0) scale(0.4);
    }
    65% {
      opacity: 1;
    }
    100% {
      opacity: 0;
      transform: translate(var(--x), calc(var(--y) + 40px)) rotate(var(--r));
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .burst {
      display: none;
    }
  }
</style>
