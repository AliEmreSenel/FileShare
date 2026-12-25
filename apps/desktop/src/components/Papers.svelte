<script lang="ts">
  /** The sheets of the app icon. Fanned out, with the arrow down, for a drop. */
  export let fanned = false;
</script>

<span class="papers" class:fanned aria-hidden="true">
  <span class="paper p1"></span>
  <span class="paper p2"><i></i><i></i><i></i></span>
  <span class="paper p3">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 19V5M5.5 11.5 12 5l6.5 6.5" />
    </svg>
  </span>
</span>

<style>
  .papers {
    position: relative;
    display: block;
    width: 84px;
    height: 108px;
  }

  .paper {
    position: absolute;
    inset: 0;
    border-radius: 15px;
    transform-origin: 50% 120%;
    transition: transform 0.5s var(--spring);
  }

  .p1 {
    background: var(--pop);
    transform: rotate(-13deg);
  }

  .p2 {
    background: #a9bcff;
    transform: rotate(-2deg);
    padding: 18px 15px;
  }

  .p2 i {
    display: block;
    height: 6px;
    margin-bottom: 7px;
    border-radius: 9px;
    background: rgba(20, 40, 150, 0.28);
  }

  .p2 i:last-child {
    width: 60%;
  }

  .p3 {
    display: grid;
    place-items: center;
    background: var(--paper-front, #fff);
    color: var(--paper-ink, #2446f5);
    transform: rotate(9deg);
  }

  .p3 svg {
    width: 44px;
    height: 44px;
    transition: transform 0.5s var(--spring);
  }

  .fanned .p1 {
    transform: rotate(-32deg);
  }

  .fanned .p2 {
    transform: rotate(-4deg) translateY(-8px);
  }

  .fanned .p3 {
    transform: rotate(25deg);
  }

  .fanned .p3 svg {
    transform: rotate(155deg);
  }
</style>
