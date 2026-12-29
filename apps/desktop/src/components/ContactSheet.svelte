<script lang="ts">
  // All there is about a person, whichever ways lead to them.
  import { onDestroy } from 'svelte';
  import Sheet from './Sheet.svelte';
  import { follow, whileOpen } from '../lib/page';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import ModuleActions from './ModuleActions.svelte';
  import SafetyWords from './SafetyWords.svelte';
  import Toggle from './Toggle.svelte';
  import { api, baseName, isMobile, isWeb, pickDestinationFolder } from '../lib/api';
  import { formatLimit, LIMIT_PRESETS, versionText } from '../lib/format';
  import { hasSeveral, nameOf, networks, wayLabel } from '../lib/people';
  import type { Person, RateLimits } from '../lib/types';

  export let person: Person;
  export let onChanged: () => Promise<void>;
  export let onSend: (p: Person) => void;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onClose: () => void;
  const close = whileOpen(() => onClose());
  /** Say who else they are. */
  export let onSame: (() => void) | null = null;

  let name = person.name;

  $: ways = person.ways ?? [person];
  /** Those that are FileShare, and those that a module has. */
  $: devices = ways.filter((w) => w.peer?.peer);
  $: others = ways.filter((w) => w.module);
  /** Only devices can be given a name. */
  $: renamed = nameOf(ways);
  // It may change while this is open, on their device too. What the user writes
  // here stays.
  let known = name;
  $: [name, known] = follow(name, known, person.name);

  /** Whether it worked. */
  async function change(how: () => Promise<unknown>): Promise<boolean> {
    try {
      await how();
      await onChanged();
      return true;
    } catch (e) {
      onNotify('error', String(e));
      return false;
    }
  }

  const forDevices = (what: Omit<Parameters<typeof api.updatePeer>[0], 'peer'>) =>
    change(() => Promise.all(devices.map((d) => api.updatePeer({ peer: d.peer!.peer!, ...what }))));

  // Closed with the keyboard, say: the field doesn't lose the focus first.
  onDestroy(saveName);

  async function saveName() {
    const n = name.trim();
    if (n && n !== person.name && renamed) await change(() => api.updatePeer({ peer: renamed!, name: n }));
  }

  /** The one that files go to from now on. */
  let turned = 0;
  async function use(way: Person) {
    const all = [way, ...ways.filter((w) => w !== way)];
    if (!(await change(() => api.peopleJoin(all.map((w) => w.way))))) turned++;
  }

  /** From where files aren't taken without asking, whatever is said here. */
  $: unsure = ways.filter((w) => !w.sure);

  // Speed limits for everything exchanged with them.
  let limits: RateLimits = { ...(person.ways ?? [person]).find((w) => w.peer)?.peer?.limits };
  const choices = (cur?: number | null) => [...new Set([...LIMIT_PRESETS, ...(cur ? [cur] : [])])].sort((a, b) => a - b);
  async function setLimit(dir: 'upload' | 'download', v: string) {
    const before = limits;
    limits = { ...limits, [dir]: v ? Number(v) : null };
    if (!(await forDevices({ limits }))) limits = before;
  }

  $: folder = devices[0]?.peer?.dest_dir ?? null;
  async function changeFolder() {
    const picked = await pickDestinationFolder(folder ?? undefined);
    if (picked) await forDevices({ dest_dir: picked });
  }

  const ENDS = {
    split: { ask: 'Who is someone else?', do: 'Show on its own', sub: 'It becomes a person of its own in your list.' },
    block: { ask: 'Block', do: 'Block', sub: "They can't connect or send, and what's still going on with them ends. You can unblock them in Settings." },
    remove: { ask: 'Remove', do: 'Remove', sub: 'They can still reach you as a new device.' },
  };
  let ending: keyof typeof ENDS | null = null;
  /** Which way it's about, if not all of them. */
  let only: string | null = null;
  $: choice = ending === 'remove' ? devices : ways;

  function ask(what: keyof typeof ENDS) {
    ending = what;
    only = what === 'split' ? ways[ways.length - 1].way : null;
  }

  async function end() {
    const [what, which] = [ending!, choice.filter((w) => !only || w.way === only)];
    // Or saving it would bring them back.
    if (what !== 'split') name = person.name;
    const done = await change(async () => {
      for (const w of which) {
        if (what === 'split') await api.peopleSplit(w.way);
        else if (what === 'block') await api.peopleBlock(w.way, true);
        else await api.removePeer(w.peer!.peer!);
      }
    });
    if (!done) return;
    ending = null;
    if (what !== 'split' && which.length === ways.length) close();
  }

  $: detail = person.ways
    ? hasSeveral(person) ? networks(person) : `${ways.length} devices`
    : person.module
      ? [person.module.of.name, person.module.detail].filter(Boolean).join(' · ')
      : person.online
        ? 'Connected now'
        : 'FileShare device';
</script>

<Sheet title="" {onClose}>
  <div class="head">
    <Avatar name={name || person.name} seed={person.key} size={72} online={person.online} />
    <input
      class="name"
      aria-label="Name"
      readonly={!renamed}
      bind:value={name}
      onblur={saveName}
      onkeydown={(e) => e.key === 'Enter' && (e.currentTarget as HTMLInputElement).blur()}
    />
    <p class="muted">{detail}</p>
    <button type="button" class="btn primary send" onclick={() => onSend(person)}>
      <Icon name="send" size={18} /> Send files
    </button>
  </div>

  {#each devices.filter((d) => d.version) as d (d.way)}
    <p class="small-note">{ways.length > 1 ? `${wayLabel(d, ways)}: ` : ''}{versionText(d.version!)}</p>
  {/each}

  {#each devices as d (d.way)}
    <SafetyWords
      peer={d.peer!.peer!}
      verified={!!d.verified}
      of={ways.length > 1 ? wayLabel(d, ways) : null}
      onSet={(verified) => change(() => api.updatePeer({ peer: d.peer!.peer!, verified }))}
    />
  {/each}

  {#if ways.length > 1}
    <h3 class="group-title">Send to {person.name} with</h3>
    <div class="group">
      {#each ways as w, i (w.way)}
        <label class="cell">
          {#key turned}
            <input type="radio" name="way" checked={i === 0} onchange={() => use(w)} />
          {/key}
          <span class="cell-main">
            <span class="cell-title">{wayLabel(w, ways)}</span>
            {#if w.online}<span class="cell-sub">online</span>{/if}
          </span>
        </label>
      {/each}
    </div>
  {/if}

  <div class="group apart">
    <Toggle
      title="Accept files automatically"
      disabled={unsure.length === ways.length}
      on={!!ways[0].accepts && unsure.length < ways.length}
      onSet={(on) => change(() => api.peopleAccept(person.way, on))}
    >
      {#if unsure.length === ways.length}
        {person.module ? `Not possible through ${networks(person)}` : 'Only for verified devices: do the safety check first'}
      {:else if unsure.length > 0}
        Not from {unsure.map((w) => wayLabel(w, ways)).join(', ')}, which isn’t verified
      {:else}
        Skip the question when {person.name} sends
      {/if}
    </Toggle>
    {#if devices.length > 0 && !isMobile && !isWeb}
      <div class="cell">
        <button type="button" class="way" onclick={changeFolder}>
          <span class="cell-main">
            <span class="cell-title">Save their files to</span>
            <span class="cell-sub">
              {folder ? baseName(folder) : 'The same folder as everyone’s'}{others.length > 0 ? `, unless they come through ${[...new Set(others.map((o) => o.module!.of.name))].join(' or ')}` : ''}
            </span>
          </span>
          <span class="btn plain">Change</span>
        </button>
        {#if folder}
          <button type="button" class="btn plain" onclick={() => forDevices({ dest_dir: null })}>Reset</button>
        {/if}
      </div>
    {/if}
  </div>

  {#if devices.length > 0}
    <h3 class="group-title">Speed limits for {person.name}</h3>
    <div class="group">
      {#each [['upload', 'Sending to them'], ['download', 'Receiving from them']] as const as [dir, label] (dir)}
        <label class="cell">
          <span class="cell-main"><span class="cell-title">{label}</span></span>
          <select class="input" value={limits[dir] ? String(limits[dir]) : ''} onchange={(e) => setLimit(dir, e.currentTarget.value)}>
            <option value="">No limit</option>
            {#each choices(limits[dir]) as l}<option value={String(l)}>{formatLimit(l)}</option>{/each}
          </select>
        </label>
      {/each}
    </div>
    <p class="muted small-note">App-wide and per-transfer limits apply too; the lowest one wins.</p>
  {/if}

  {#each others.filter((o) => o.module!.actions.length > 0) as o (o.way)}
    {#if ways.length > 1}<h3 class="group-title">{wayLabel(o, ways)}</h3>{/if}
    <div class="group" class:apart={ways.length === 1}>
      <ModuleActions module={o.module!.of.id} actions={o.module!.actions} {onChanged} {onNotify} />
    </div>
  {/each}

  <div class="group apart">
    {#if ending}
      {@const about = ENDS[ending]}
      <div class="cell">
        <span class="cell-main">
          <span class="cell-title">{ending === 'split' ? about.ask : `${about.ask} ${person.name}?`}</span>
          <span class="cell-sub">{about.sub}</span>
        </span>
      </div>
      {#if choice.length > 1}
        {#each ending === 'split' ? choice : [null, ...choice] as w (w?.way)}
          <label class="cell">
            <input type="radio" name="which" value={w?.way ?? null} bind:group={only} />
            <span class="cell-main">
              <span class="cell-title">{w ? `${ending === 'split' ? '' : 'Only '}${wayLabel(w, ways)}` : ending === 'remove' ? 'All their FileShare devices' : 'All ways to them'}</span>
            </span>
          </label>
        {/each}
      {/if}
      <div class="cell buttons">
        <button type="button" class="btn" onclick={() => (ending = null)}>Keep</button>
        <button type="button" class="btn" class:danger={ending !== 'split'} onclick={end}>{about.do}</button>
      </div>
    {:else}
      {#if onSame}
        <button type="button" class="cell" onclick={onSame}>
          <span class="cell-main">
            <span class="cell-title">Same person as…</span>
            <span class="cell-sub">If you have {person.name} in your list twice</span>
          </span>
        </button>
      {/if}
      {#if ways.length > 1}
        <button type="button" class="cell" onclick={() => ask('split')}>
          <span class="cell-main">
            <span class="cell-title">Not the same person…</span>
            <span class="cell-sub">If one of these is someone else</span>
          </span>
        </button>
      {/if}
      <button type="button" class="cell danger-text" onclick={() => ask('block')}>Block{ways.length > 1 ? '…' : ''}</button>
      {#if devices.length > 0}
        <button type="button" class="cell danger-text" onclick={() => ask('remove')}>Remove{devices.length > 1 ? '…' : ' contact'}</button>
      {/if}
    {/if}
  </div>
</Sheet>

<style>
  .cell-title {
    white-space: normal;
  }

  .head {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    padding-bottom: 8px;
  }

  .name {
    margin-top: 8px;
    width: 100%;
    max-width: 320px;
    text-align: center;
    font-size: 22px;
    font-weight: 700;
    border: none;
    background: transparent;
    outline: none;
    border-radius: 8px;
    padding: 2px 6px;
  }

  .name:focus {
    background: var(--surface);
  }

  .send {
    margin-top: 10px;
    min-width: 180px;
  }

  .apart {
    margin-top: 16px;
  }

  .small-note {
    margin: 6px 16px 0;
    font-size: 13px;
  }

  .way {
    display: flex;
    align-items: center;
    gap: 12px;
    flex: 1;
    min-width: 0;
    padding: 0;
    border: none;
    background: none;
    text-align: left;
  }

  select.input {
    width: auto;
  }

  .danger-text {
    color: var(--danger);
    justify-content: center;
    font-weight: 500;
  }

  .buttons {
    justify-content: flex-end;
  }
</style>
