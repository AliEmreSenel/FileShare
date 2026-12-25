<script lang="ts">
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import Papers from './Papers.svelte';
  import ModuleActions from './ModuleActions.svelte';
  import type { ModuleAction, Person } from '../lib/types';
  import { ring } from '../lib/ring';

  /** Everyone files can go to: contacts, nearby devices and whom modules reach. */
  export let people: Person[];
  export let dragging = false;
  /** Key of the person the dragged files are held over. */
  export let over: string | null = null;
  export let canPickFolder = false;
  /** The line under someone's name. */
  export let about: (p: Person) => string;
  export let hasMore: (p: Person) => boolean;
  /** What each module says and offers. */
  export let sections: { id: string; name: string; actions: ModuleAction[]; notes: string[] }[] = [];
  export let onModulesChanged: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onSend: (to: Person | null, folder?: boolean) => void;
  export let onAbout: (p: Person) => void;
  export let onAdd: () => void;

  let width = 0;
  let height = 0;

  // Not measured yet (or hidden): assume the default window.
  $: seats = ring(people.length, width || 523, height || 590);
  /** No room around the pile: everyone goes in rows. */
  $: crowd = !seats;
  $: target = people.find((p) => p.key === over)?.name ?? null;
  $: offers = sections.filter((s) => s.actions.length + s.notes.length > 0);
  /** A module is at something, like looking for devices. */
  $: searching = sections.some((s) => s.actions.some((a) => a.busy));
</script>

<section class="stage" class:dragging class:crowd class:empty={people.length === 0}>
  <div class="floor" bind:clientWidth={width} bind:clientHeight={height} style="--r:{seats?.r ?? 0}px">
    {#if !crowd}
      <span class="ring r1"></span><span class="ring r2"></span><span class="ring r3"></span>
      {#if searching && !dragging}<span class="ring pulse"></span>{/if}
    {/if}

    <div class="pile">
      <button
        type="button"
        class="papers-btn"
        aria-label={people.length ? 'Send files' : 'Add someone'}
        onclick={() => (people.length ? onSend(null) : onAdd())}
      >
        <Papers fanned={dragging} />
      </button>
      {#if dragging}
        <p class="say" role="status">
          <b>{target ? `Send to ${target}` : people.length ? 'Drop on someone' : 'Drop them here'}</b>
          <span>{target ? 'Let go, it starts right away' : people.length ? 'or anywhere to choose' : 'then add who gets them'}</span>
        </p>
      {:else if people.length === 0}
        <p class="say big">
          <b>Send files to anyone</b>
          <span>Any size, to people and your own devices.</span>
        </p>
        <button type="button" class="btn go" onclick={onAdd}><Icon name="plus" size={18} /> Add someone</button>
      {:else}
        <span class="send">
          <button type="button" class="btn go" onclick={() => onSend(null)}>Send files</button>
          {#if canPickFolder}
            <button type="button" class="btn go" aria-label="Send a folder" title="Send a folder" onclick={() => onSend(null, true)}>
              <Icon name="folder" size={18} />
            </button>
          {/if}
        </span>
      {/if}
    </div>

    <div class="people">
      {#each people as p, i (p.key)}
        <div class="who" class:over={over === p.key} data-drop={p.key} style="--x:{seats?.at[i].x ?? 0}px;--y:{seats?.at[i].y ?? 0}px;--i:{i}">
          <button type="button" class="face" title={dragging ? null : `Send to ${p.name} (${about(p)})`} onclick={() => onSend(p)}>
            <Avatar name={p.name} seed={p.key} size={68} online={p.online} />
            <span class="name">{p.name}</span>
            <span class="sub">{about(p)}</span>
          </button>
          {#if hasMore(p)}
            <button type="button" class="about" aria-label="About {p.name}" title="About {p.name}" onclick={() => onAbout(p)}>
              <Icon name="more" size={16} />
            </button>
          {/if}
        </div>
      {/each}
    </div>
  </div>

  {#if offers.length > 0}
    <footer>
      {#each offers as s (s.id)}
        <div class="module">
          <b>{s.name}</b>
          <ModuleActions compact module={s.id} actions={s.actions} onChanged={onModulesChanged} {onNotify} />
          {#each s.notes as line}<span class="note">{line}</span>{/each}
        </div>
      {/each}
    </footer>
  {/if}
</section>

<style>
  .stage {
    display: flex;
    flex-direction: column;
    height: var(--stage-height, 460px);
    border-radius: 30px;
    background: var(--stage);
    color: #fff;
    overflow: hidden;
    /* What sits on the stage borders on it (the online dots). */
    --surface: var(--stage);
    --online: #4be3a4;
    scrollbar-color: rgba(255, 255, 255, 0.4) transparent;
  }

  .stage :focus-visible {
    outline-color: #fff;
  }

  .floor {
    position: relative;
    flex: 1;
    min-height: 0;
  }

  .ring,
  .pile,
  .stage:not(.crowd) .who {
    position: absolute;
    left: 50%;
    top: 50%;
  }

  .ring {
    width: calc(var(--r) * 2 * var(--k));
    height: calc(var(--r) * 2 * var(--k));
    border-radius: 50%;
    background: rgba(255, 255, 255, 0.055);
    transform: translate(-50%, -50%);
    transition: transform 0.6s var(--spring);
  }

  .r1 {
    --k: 0.62;
  }

  .r2 {
    --k: 1.02;
  }

  .r3 {
    --k: 1.5;
  }

  .dragging .ring {
    transform: translate(-50%, -50%) scale(1.07);
  }

  .pulse {
    --k: 1.5;
    background: none;
    border: 2px solid rgba(255, 255, 255, 0.4);
    animation: pulse 3.6s ease-out infinite;
  }

  @keyframes pulse {
    from {
      transform: translate(-50%, -50%) scale(0.3);
      opacity: 0.9;
    }
    to {
      transform: translate(-50%, -50%) scale(1.1);
      opacity: 0;
    }
  }

  .pile {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
    transform: translate(-50%, -50%);
    text-align: center;
  }

  .papers-btn {
    padding: 0;
    border: none;
    background: none;
    border-radius: 18px;
    transition: transform 0.35s var(--spring);
  }

  .papers-btn:hover {
    transform: translateY(-4px) rotate(-3deg);
  }

  .papers-btn:active {
    transform: scale(0.95);
  }

  .send {
    display: flex;
    gap: 2px;
  }

  .go {
    min-height: 42px;
    padding: 0 18px;
    background: var(--pop);
    color: var(--pop-ink);
  }

  .send .go:not(:only-child):first-child {
    border-radius: 999px 7px 7px 999px;
    padding-right: 14px;
  }

  .send .go:not(:only-child):last-child {
    border-radius: 7px 999px 999px 7px;
    padding: 0 14px 0 12px;
  }

  .say {
    width: 200px;
  }

  .say b,
  .say span {
    display: block;
  }

  .say b {
    font-family: var(--display);
    font-size: 20px;
    font-weight: 700;
    line-height: 1.15;
    overflow-wrap: anywhere;
  }

  .say span {
    margin-top: 3px;
    font-size: 13px;
    color: rgba(255, 255, 255, 0.86);
  }

  .say.big {
    width: 290px;
  }

  .say.big b {
    font-size: 30px;
    font-weight: 750;
    letter-spacing: -0.015em;
  }

  .say.big span {
    margin-top: 8px;
    font-size: 15px;
  }

  .who {
    position: relative;
    width: 112px;
  }

  .stage:not(.crowd) .who {
    transform: translate(calc(-50% + var(--x)), calc(-50% + var(--y)));
    transition: transform 0.6s var(--spring);
    animation: arrive 0.6s var(--spring) backwards;
    animation-delay: calc(var(--i) * 45ms);
  }

  @keyframes arrive {
    from {
      transform: translate(-50%, -50%) scale(0.3);
      opacity: 0;
    }
  }

  .face {
    display: flex;
    flex-direction: column;
    align-items: center;
    width: 100%;
    padding: 4px;
    border: none;
    border-radius: 24px;
    background: none;
    transition: transform 0.35s var(--spring);
  }

  .face:hover {
    transform: translateY(-3px);
  }

  .face:active {
    transform: scale(0.95);
  }

  .over .face {
    transform: scale(1.18);
  }

  /* While files are in the air, the others step back. */
  .dragging .who:not(.over) {
    opacity: 0.75;
  }

  .name,
  .sub {
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Device names are long, and the end is what tells them apart. */
  .name {
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    white-space: normal;
    overflow-wrap: anywhere;
    text-wrap: balance;
    margin-top: 7px;
    font-weight: 600;
    font-size: 14px;
    line-height: 1.25;
  }

  .over .name {
    /* A spread shadow, not padding, so the name never rewraps mid-drag. */
    border-radius: 6px;
    background: var(--pop);
    box-shadow: 0 0 0 4px var(--pop);
    color: var(--pop-ink);
  }

  .sub {
    font-size: 12px;
    color: rgba(255, 255, 255, 0.82);
  }

  .about {
    position: absolute;
    top: 0;
    right: 6px;
    display: grid;
    place-items: center;
    width: 26px;
    height: 26px;
    padding: 0;
    border: none;
    border-radius: 50%;
    background: rgba(10, 20, 90, 0.45);
    opacity: 0;
    transition: opacity 0.15s;
  }

  .who:hover .about,
  .about:focus-visible {
    opacity: 1;
  }

  @media (hover: none) {
    .about {
      opacity: 1;
    }
  }

  /* No room for a ring: the pile on top, everyone in rows below. */
  .crowd .floor {
    display: flex;
    flex-direction: column;
    padding-top: 34px;
  }

  .crowd .pile {
    position: static;
    transform: none;
    flex-direction: row;
    justify-content: center;
    gap: 40px;
    flex: none;
    padding-bottom: 20px;
    text-align: left;
  }

  /* Only the people scroll: sending stays in reach. */
  .crowd .people {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 6px 18px 20px;
    align-content: start;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(108px, 1fr));
    gap: 16px 4px;
    justify-items: center;
  }

  /* As many modules as there are: they wrap, and scroll before they take the stage over. */
  footer {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px 18px;
    flex: none;
    max-height: 32%;
    overflow-y: auto;
    padding: 12px 20px 16px;
    border-top: 1px solid rgba(255, 255, 255, 0.14);
    font-size: 13px;
    color: rgba(255, 255, 255, 0.86);
  }

  .module {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 8px;
    min-width: 0;
  }

  .module b {
    font-weight: 600;
  }

  .note {
    min-width: 0;
    overflow-wrap: anywhere;
  }
</style>
