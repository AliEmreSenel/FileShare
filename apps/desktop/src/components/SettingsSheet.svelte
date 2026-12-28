<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Avatar from './Avatar.svelte';
  import CopyButton from './CopyButton.svelte';
  import ModuleSettings from './ModuleSettings.svelte';
  import { follow } from '../lib/page';
  import { api, askToNotify, baseName, isMobile, isWeb, mayNotify, pickDestinationFolder } from '../lib/api';
  import type { MayNotify } from '../lib/host';
  import Toggle from './Toggle.svelte';
  import { passesOn, passOn } from '../lib/relay';
  import { unnamed } from '../lib/via';
  import { formatBytes, formatLimit, LIMIT_PRESETS } from '../lib/format';
  import type {
    AppConfig,
    Blocked,
    GuiStatus,
    QrPayload,
  } from '../lib/types';

  export let status: GuiStatus | null;
  export let onModulesChanged: () => Promise<void> = async () => {};
  export let onStatusChanged: () => Promise<void>;
  export let onOpenRelays: () => void = () => {};
  export let onRunSetup: () => void = () => {};
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onClose: () => void;

  let cfg: AppConfig | null = null;
  let name = status?.name ?? '';
  let known = name;
  $: [name, known] = follow(name, known, status?.name ?? '');
  let qr: QrPayload | null = null;
  let blocked: Blocked[] = [];
  /** Nothing where there's no such thing. */
  let atLogin: boolean | null = null;

  async function refreshBlocked() {
    blocked = await api.peopleBlocked().catch(() => []);
  }

  async function unblock(way: string) {
    try {
      await api.peopleBlock(way, false);
      await refreshBlocked();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  let notifies: MayNotify = 'yes';
  async function setNotify(key: 'gui.notify_offers' | 'gui.notify_completions', on: boolean) {
    if (on && notifies === 'ask') notifies = await askToNotify().catch(() => 'no' as const);
    await set(key, on);
  }

  async function setAtLogin(on: boolean) {
    try {
      atLogin = await api.startAtLogin(on);
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  onMount(async () => {
    void mayNotify().then((may) => (notifies = may), () => {});
    void api.startAtLogin().then((is) => (atLogin = is), () => {});
    cfg = await api.getConfig().catch((e) => {
      onNotify('error', `Couldn't load all settings: ${String(e)}`);
      return null;
    });
    await refreshBlocked();
  });

  let advanced = false;
  /** Choices and text start over when they couldn't be changed: they stay as
   * they were put otherwise. */
  let refused = 0;

  const set = (key: string, value: unknown) => change(() => api.setConfig(key, value));
  async function change(how: () => Promise<AppConfig>) {
    try {
      cfg = await how();
      await onStatusChanged();
    } catch (e) {
      refused++;
      onNotify('error', `Could not change setting: ${String(e)}`);
    }
  }

  const limitChoices = (cur?: number | null) => [...new Set([...LIMIT_PRESETS, ...(cur ? [cur] : [])])].sort((a, b) => a - b);
  const setLimit = (key: 'node.upload_limit' | 'node.download_limit', v: string) => set(key, v ? Number(v) : null);

  // Closed with the keyboard, say: the field doesn't lose the focus first.
  onDestroy(saveName);

  async function saveName() {
    const n = name.trim();
    if (n === known) return;
    await set('node.display_name', n || null);
  }

  async function toggleQr() {
    try {
      qr = qr ? null : await api.myQr();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function changeDownloads() {
    const picked = await pickDestinationFolder(status?.download_dir);
    if (picked) await set('node.download_dir', picked);
  }

  let restarting = false;
  async function restart() {
    restarting = true;
    try {
      await api.restartApp();
    } catch (e) {
      onNotify('error', `Couldn't start again: ${String(e)}`);
    }
    restarting = false;
  }

  $: relays = cfg ? passesOn(cfg) : '';

  const list = (text: string) => text.split(',').map((s) => s.trim()).filter(Boolean);
</script>

<Sheet title="Settings" {onClose}>
  <div class="me">
    <Avatar name={name || 'Me'} seed={status?.peer_id ?? 'me'} size={64} />
    <input
      class="name"
      aria-label="Device name"
      placeholder="Name this device"
      bind:value={name}
      onblur={saveName}
      onkeydown={(e) => e.key === 'Enter' && (e.currentTarget as HTMLInputElement).blur()}
    />
    <p class="muted id mono">ID {status?.fingerprint ?? '…'}</p>
    <button type="button" class="btn plain" onclick={toggleQr}>
      {qr ? 'Hide my contact card' : 'Show my contact card'}
    </button>
    {#if qr}
      {#if qr.svg}<div class="qr">{@html qr.svg}</div>{/if}
      <CopyButton text={qr.uri} label="Copy link" />
    {/if}
  </div>

  {#if status?.restart}
    <div class="restart">
      {#if isMobile && !isWeb}
        Some changes only count once you close FileShare and open it again.
      {:else}
        <span>Some changes only count once FileShare has started again. Transfers go on after that.</span>
        <button type="button" class="btn" disabled={restarting} onclick={restart}>{isWeb ? 'Reload' : 'Restart'}</button>
      {/if}
    </div>
  {/if}

  <h3 class="group-title">This device</h3>
  <div class="group">
    {#if cfg?.discovery}
      <Toggle title="Visible to people nearby" on={cfg.discovery.discoverable} onSet={(on) => set('discovery.discoverable', on)}>
        People you don't know can see this device and offer you files. Your contacts always can.
      </Toggle>
    {/if}
    {#if !isMobile && !isWeb && status}
      <button type="button" class="cell" onclick={changeDownloads}>
        <span class="cell-main">
          <span class="cell-title">Save files to</span>
          <span class="cell-sub">{baseName(status.download_dir)}</span>
        </span>
        <span class="btn plain">Change</span>
      </button>
    {/if}
    {#if atLogin !== null}
      <Toggle title="Start at login" on={atLogin} onSet={setAtLogin}>
        In the background, so that files arrive without opening FileShare first.
      </Toggle>
    {/if}
    {#if cfg?.gui}
      {#snippet cannot()}
        {isWeb && !('Notification' in window)
          ? 'This browser only shows them for FileShare on the Home Screen.'
          : `${isWeb ? 'This browser' : 'Your device'} doesn't let FileShare show them.`}
      {/snippet}
      {#each [['gui.notify_offers', 'Notify me of incoming files', cfg.gui.notify_offers], ['gui.notify_completions', 'Notify me about transfers', cfg.gui.notify_completions]] as const as [key, title, on] (key)}
        <Toggle
          {title}
          on={on && notifies === 'yes'}
          disabled={notifies === 'no'}
          onSet={(on) => setNotify(key, on)}
          children={notifies === 'no' && key === 'gui.notify_offers' ? cannot : null}
        />
      {/each}
    {/if}
  </div>

  {#if cfg?.node && cfg.node.pause_on_metered !== undefined}
    <h3 class="group-title">Network and speed</h3>
    <div class="group">
      <Toggle title="Wait for Wi-Fi" on={cfg.node.pause_on_metered} onSet={(on) => set('node.pause_on_metered', on)}>
        Hold transfers on mobile data and other metered networks. You can still let one continue.
        {#if status?.metered}<b>You're on a metered network now.</b>{/if}
      </Toggle>
      {#key refused}
        {#each [['node.upload_limit', 'Upload limit', cfg.node.upload_limit], ['node.download_limit', 'Download limit', cfg.node.download_limit]] as const as [key, title, cur] (key)}
          <label class="cell">
            <span class="cell-main">
              <span class="cell-title">{title}</span>
              <span class="cell-sub">For everything, across all devices</span>
            </span>
            <select class="input" value={cur ? String(cur) : ''} onchange={(e) => setLimit(key, e.currentTarget.value)}>
              <option value="">No limit</option>
              {#each limitChoices(cur) as l}<option value={String(l)}>{formatLimit(l)}</option>{/each}
            </select>
          </label>
        {/each}
      {/key}
    </div>
  {/if}

  <ModuleSettings onChanged={onModulesChanged} onSet={set} {onNotify} />

  {#if blocked.length > 0}
    <h3 class="group-title">Blocked</h3>
    <div class="group">
      {#each blocked as p (p.to)}
        <div class="cell">
          <span class="cell-main">
            <span class="cell-title">{p.name?.trim() || (p.to.includes('://') ? p.to : unnamed(p.to))}</span>
            <span class="cell-sub">Can't connect or send you anything</span>
          </span>
          <button type="button" class="btn plain" onclick={() => unblock(p.to)}>Unblock</button>
        </div>
      {/each}
    </div>
  {/if}

  {#if cfg?.discovery && cfg?.transports}
    <details bind:open={advanced}>
      <summary class="group-title">Advanced</summary>
      {#key refused}
        <div class="group">
          {#if cfg.node?.metered}
            <label class="cell">
              <span class="cell-main">
                <span class="cell-title">This network is metered</span>
                <span class="cell-sub">Automatic asks your system</span>
              </span>
              <select class="input" value={cfg.node.metered} onchange={(e) => set('node.metered', e.currentTarget.value)}>
                <option value="auto">Automatic</option>
                <option value="always">Always</option>
                <option value="never">Never</option>
              </select>
            </label>
          {/if}
          {#if cfg.relay && !isMobile && !isWeb}
            <label class="cell column">
              <span class="cell-main">
                <span class="cell-title">Pass on other people's transfers</span>
                <span class="cell-sub">When they can't connect directly. They're encrypted, take at most 2 MB/s, and never mobile data.</span>
              </span>
              <select class="input" value={relays} onchange={(e) => change(() => passOn(cfg!, e.currentTarget.value))}>
                <option value="">Nobody's</option>
                <option value="pass">With a pass from me</option>
                <option value="open">Everyone's</option>
                {#if !['', 'pass', 'open'].includes(relays)}<option value={relays}>As in the settings file</option>{/if}
              </select>
            </label>
          {/if}
          <button type="button" class="cell" onclick={onOpenRelays}>
            <span class="cell-main">
              <span class="cell-title">Relays and passes</span>
              <span class="cell-sub">What transfers go through when nothing else works, and who may use yours</span>
            </span>
            <span class="btn plain">Open</span>
          </button>
        </div>
        <div class="group">
          <label class="cell column">
            <span class="cell-main">
              <span class="cell-title">Servers</span>
              <span class="cell-sub">People find each other there, and connect through them when nothing else works.</span>
            </span>
            <input
              class="input mono"
              value={cfg.discovery.rendezvous_servers.join(', ')}
              onchange={(e) => set('discovery.rendezvous_servers', list(e.currentTarget.value))}
            />
          </label>
          <label class="cell column">
            <span class="cell-main">
              <span class="cell-title">STUN servers</span>
              <span class="cell-sub">They tell this device its address on the internet, for direct connections. You can put your own here.</span>
            </span>
            <input
              class="input mono"
              value={cfg.transports.stun_servers.join(', ')}
              onchange={(e) => set('transports.stun_servers', list(e.currentTarget.value))}
            />
          </label>
        </div>
      {/key}
    </details>
  {/if}

  <button type="button" class="btn plain setup-again" onclick={onRunSetup}>Run first-time setup again</button>

  <p class="version muted">
    {isWeb
      ? 'FileShare in the browser. Keep this tab open to receive files; downloads resume if it closes. This browser holds your device key: clearing its site data makes this a new device, so install the app if you want one that lasts.'
      : `FileShare ${status?.version ?? ''}`}
  </p>
</Sheet>

<style>
  .cell-title {
    white-space: normal;
  }

  .me {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 4px;
    padding: 4px 0 8px;
  }

  .name {
    margin-top: 6px;
    width: 100%;
    max-width: 320px;
    text-align: center;
    font-size: 20px;
    font-weight: 700;
    border: none;
    background: transparent;
    outline: none;
    border-radius: 8px;
  }

  .name:focus {
    background: var(--surface);
  }

  .id {
    font-size: 12px;
  }

  .qr {
    width: 180px;
    padding: 10px;
    border-radius: 12px;
    background: #fff;
    margin-top: 6px;
  }

  .qr :global(svg) {
    display: block;
    width: 100%;
    height: auto;
  }

  .restart {
    position: sticky;
    top: 0;
    z-index: 1;
    display: flex;
    align-items: center;
    gap: 12px;
    margin: 8px 0 0;
    padding: 10px 14px;
    border-radius: 12px;
    background: linear-gradient(var(--accent-soft), var(--accent-soft)), var(--bg);
    font-size: 14px;
  }

  .column {
    flex-direction: column;
    align-items: stretch;
  }

  .cell:not(.column) > select.input {
    width: auto;
  }

  details {
    margin-top: 4px;
  }

  details .group + .group {
    margin-top: 12px;
  }

  summary {
    cursor: pointer;
    list-style: none;
  }

  summary::-webkit-details-marker {
    display: none;
  }

  summary::after {
    content: ' ›';
  }

  details[open] summary::after {
    content: ' ⌄';
  }

  .setup-again {
    display: block;
    margin: 20px auto 0;
  }

  .version {
    text-align: center;
    font-size: 12px;
    margin: 20px 0 4px;
  }
</style>
