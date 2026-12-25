<script lang="ts">
  import Papers from './Papers.svelte';

  /** Who the dragged files are held over, if anyone. */
  export let over: string | null = null;
</script>

<div class="tray" class:over={!!over} role="status">
  <Papers fanned />
  <span class="copy">
    <b>{over ? `Let go to send to ${over}` : 'Drop on someone'}</b>
    <span>{over ? 'It starts right away' : 'or anywhere to choose later'}</span>
  </span>
</div>

<style>
  .tray {
    position: fixed;
    z-index: 50;
    left: 50%;
    bottom: calc(20px + var(--safe-bottom));
    display: flex;
    align-items: center;
    gap: 44px;
    width: min(470px, calc(100% - 32px));
    height: 92px;
    padding: 0 28px 0 52px;
    border-radius: 26px;
    background: var(--stage);
    color: #fff;
    box-shadow: 0 16px 50px rgba(8, 14, 40, 0.35);
    transform: translateX(-50%);
    animation: up 0.4s var(--spring);
    /* Drops go through to whatever is under it. */
    pointer-events: none;
  }

  /* The sheets stick out of the top of the tray. */
  .tray > :global(.papers) {
    flex: none;
    margin-top: -46px;
  }

  .copy {
    min-width: 0;
  }

  .copy b,
  .copy span {
    display: block;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .copy b {
    font-family: var(--display);
    font-size: 22px;
    font-weight: 700;
    line-height: 1.2;
  }

  .copy span {
    color: rgba(255, 255, 255, 0.86);
    font-size: 14px;
  }

  @media (max-width: 480px) {
    .tray {
      gap: 38px;
      padding: 0 16px 0 40px;
    }

    .copy b {
      font-size: 18px;
    }
  }

  /* Wide windows say it on the stage. */
  @media (min-width: 900px) {
    .tray {
      display: none;
    }
  }

  @keyframes up {
    from {
      transform: translate(-50%, 160px);
    }
  }
</style>
