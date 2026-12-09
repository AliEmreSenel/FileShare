<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { isPermissionGranted, requestPermission } from '@tauri-apps/plugin-notification';
  import Avatar from './Avatar.svelte';
  import Icon from './Icon.svelte';
  import { api, baseName, isMobile, isWeb, pickDestinationFolder } from '../lib/api';
  import { onboardingSteps, serverState, type ServerState, type Step } from '../lib/onboarding';
  import type { BlipStatus, GuiStatus, RelayInfo } from '../lib/types';

  export let status: GuiStatus | null;
  export let blip: BlipStatus | null;
  export let onStatusChanged: () => Promise<void>;
  export let onBlipChanged: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  /** Setup is over; `add` opens the Add sheet on the given page. */
  export let onFinish: (add: 'mycode' | 'enter' | 'nearby' | null) => void;

  let steps: Step[] = [];
  let index = 0;
  $: step = steps[index];

  onMount(async () => {
    const notifications = !isWeb && !(await isPermissionGranted().catch(() => true));
    steps = onboardingSteps({
      web: isWeb,
      mobile: isMobile,
      blip: !!blip?.available && !blip.logged_in,
      notifications,
    });
  });

  function next() {
    if (index < steps.length - 1) index += 1;
    else onFinish(null);
  }

  // Welcome: the device's name
  let name = status?.name ?? '';
  let saving = false;
  async function saveName() {
    const n = name.trim();
    if (n && n !== (status?.name ?? '')) {
      saving = true;
      try {
        await api.setConfig('node.display_name', n);
        await onStatusChanged();
      } catch (e) {
        onNotify('error', `Could not save the name: ${String(e)}`);
        return;
      } finally {
        saving = false;
      }
    }
    next();
  }

  async function changeDownloads() {
    const picked = await pickDestinationFolder(status?.download_dir);
    if (!picked) return;
    try {
      await api.setConfig('node.download_dir', picked);
      await onStatusChanged();
    } catch (e) {
      onNotify('error', `Could not change the folder: ${String(e)}`);
    }
  }

  // Connection check, while that step shows
  let relays: RelayInfo[] | null = null;
  let checkStart = 0;
  let waited = 0;
  let poll: ReturnType<typeof setInterval> | null = null;
  $: server = serverState(relays, waited) as ServerState;
  $: lan = !!status?.discovery.includes('lan');
  async function check() {
    waited = Date.now() - checkStart;
    relays = await api
      .relayList()
      .then((r) => r.relays)
      .catch(() => relays);
  }
  $: if (step === 'connection' && !poll) {
    checkStart = Date.now();
    void check();
    poll = setInterval(check, 1500);
  } else if (step !== 'connection' && poll) {
    clearInterval(poll);
    poll = null;
  }
  $: if (poll && server !== 'checking') {
    clearInterval(poll);
    poll = null;
  }
  onDestroy(() => {
    if (poll) clearInterval(poll);
  });

  // Blip sign-in
  let email = '';
  let code = '';
  let codeSent = false;
  let busy = false;
  async function requestCode(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    try {
      await api.blipRequestCode(email);
      codeSent = true;
    } catch (err) {
      onNotify('error', String(err));
    } finally {
      busy = false;
    }
  }
  async function login(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    try {
      await api.blipLogin(code);
      await onBlipChanged();
      onNotify('success', 'Signed in to Blip.');
      next();
    } catch (err) {
      onNotify('error', String(err));
    } finally {
      busy = false;
    }
  }

  async function allowNotifications() {
    await requestPermission().catch(() => 'denied');
    next();
  }
</script>

<div class="onboarding" role="dialog" aria-modal="true" aria-label="Set up FileShare">
  <header>
    {#if index > 0}
      <button type="button" class="icon-btn" aria-label="Back" onclick={() => (index -= 1)}>
        <Icon name="back" />
      </button>
    {:else}
      <span class="spacer"></span>
    {/if}
    <div class="dots" aria-hidden="true">
      {#each steps as s, i (s)}<span class:on={i === index}></span>{/each}
    </div>
    <button type="button" class="btn plain skip" onclick={() => onFinish(null)}>Skip</button>
  </header>

  <div class="body">
    {#if step === 'welcome'}
      <div class="hero"><Icon name="send" size={34} /></div>
      <h1>Welcome to FileShare</h1>
      <p class="lead">Send files of any size straight to people and to your own devices.</p>
      <form
        class="stack"
        onsubmit={(e) => {
          e.preventDefault();
          void saveName();
        }}
      >
        <label class="label" for="device-name">Name this device</label>
        <div class="name-row">
          <Avatar name={name || 'Me'} seed={status?.peer_id ?? 'me'} size={44} />
          <!-- svelte-ignore a11y_autofocus -->
          <input id="device-name" class="input" placeholder={isMobile ? 'e.g. My phone' : 'e.g. My laptop'} bind:value={name} autofocus />
        </div>
        <p class="note">People see this name when you send them files.</p>
        <button type="submit" class="btn primary block" disabled={saving}>Continue</button>
      </form>
    {:else if step === 'files'}
      <div class="hero"><Icon name="folder" size={34} /></div>
      <h1>Where files go</h1>
      <p class="lead">Files you accept are saved here. You can choose another folder for each transfer.</p>
      <div class="group">
        <button type="button" class="cell" onclick={changeDownloads}>
          <Icon name="folder" />
          <span class="cell-main">
            <span class="cell-title">{status ? baseName(status.download_dir) : '…'}</span>
            <span class="cell-sub mono">{status?.download_dir ?? ''}</span>
          </span>
          <span class="btn plain">Change</span>
        </button>
      </div>
      <button type="button" class="btn primary block" onclick={next}>Continue</button>
    {:else if step === 'connection'}
      <div class="hero"><Icon name="wifi" size={34} /></div>
      <h1>Checking your connection</h1>
      <p class="lead">FileShare connects straight to the other device when it can, and through a server when it can't.</p>
      <div class="group">
        <div class="cell">
          <span class="state {server}">
            {#if server === 'connected'}<Icon name="check" size={16} />{:else if server === 'checking'}<span class="spin"></span>{:else}<Icon name="alert" size={16} />{/if}
          </span>
          <span class="cell-main">
            <span class="cell-title">FileShare server</span>
            <span class="cell-sub">
              {server === 'connected'
                ? 'Connected. You can reach people anywhere.'
                : server === 'checking'
                  ? 'Connecting…'
                  : server === 'none'
                    ? 'No server set. You can reach devices on this network and saved contacts.'
                    : "Can't reach it. You can still send on this network. Check your internet connection, or change servers in Settings → Advanced."}
            </span>
          </span>
        </div>
        <div class="cell">
          <span class="state {lan ? 'connected' : 'none'}">
            <Icon name={lan ? 'check' : 'alert'} size={16} />
          </span>
          <span class="cell-main">
            <span class="cell-title">Local network</span>
            <span class="cell-sub">{lan ? 'Finds devices with FileShare on this network.' : 'Off. Turn it on in Settings → Advanced.'}</span>
          </span>
        </div>
        {#if !isMobile && status}
          <div class="cell">
            <span class="state {status.mode === 'daemon' ? 'connected' : 'none'}">
              <Icon name={status.mode === 'daemon' ? 'check' : 'alert'} size={16} />
            </span>
            <span class="cell-main">
              <span class="cell-title">Background service</span>
              <span class="cell-sub">
                {status.mode === 'daemon'
                  ? 'Running. Transfers continue after you close this window.'
                  : 'FileShare runs inside this app, so quitting it stops transfers. Installing fileshared next to the app keeps them going.'}
              </span>
            </span>
          </div>
        {/if}
      </div>
      <button type="button" class="btn primary block" onclick={next}>
        {server === 'checking' ? 'Continue without waiting' : 'Continue'}
      </button>
    {:else if step === 'blip'}
      <div class="hero"><Icon name="search" size={34} /></div>
      <h1>Use Blip too?</h1>
      <p class="lead">Sign in with your Blip account to send to and receive from people who use Blip.</p>
      {#if !codeSent}
        <form class="stack" onsubmit={requestCode}>
          <input class="input" type="email" placeholder="Blip account email" autocapitalize="off" bind:value={email} />
          <button type="submit" class="btn primary block" disabled={busy || !email.includes('@')}>Send me a code</button>
        </form>
      {:else}
        <form class="stack" onsubmit={login}>
          <input class="input" inputmode="numeric" autocomplete="one-time-code" placeholder="Code from the email" bind:value={code} />
          <button type="submit" class="btn primary block" disabled={busy || !code.trim()}>Sign in</button>
        </form>
      {/if}
      <button type="button" class="btn plain block" onclick={next}>Not now</button>
    {:else if step === 'notifications'}
      <div class="hero"><Icon name="inbox" size={34} /></div>
      <h1>Know when files arrive</h1>
      <p class="lead">FileShare can tell you when someone wants to send you files, and you can accept or decline right from the notification.</p>
      <button type="button" class="btn primary block" onclick={allowNotifications}>Allow notifications</button>
      <button type="button" class="btn plain block" onclick={next}>Not now</button>
    {:else if step === 'people'}
      <div class="hero"><Icon name="plus" size={34} /></div>
      <h1>Add your first person</h1>
      <p class="lead">Add someone once and they stay in your list. You can also add your own devices.</p>
      <div class="group">
        <button type="button" class="cell" onclick={() => onFinish('mycode')}>
          <Icon name="qr" />
          <span class="cell-main">
            <span class="cell-title">Show my code</span>
            <span class="cell-sub">They type it, or scan it, on their device</span>
          </span>
          <Icon name="chevron" size={18} />
        </button>
        <button type="button" class="cell" onclick={() => onFinish('enter')}>
          <Icon name="plus" />
          <span class="cell-main">
            <span class="cell-title">Enter their code</span>
            <span class="cell-sub">Or paste a fileshare:// link</span>
          </span>
          <Icon name="chevron" size={18} />
        </button>
        <button type="button" class="cell" onclick={() => onFinish('nearby')}>
          <Icon name="wifi" />
          <span class="cell-main">
            <span class="cell-title">Nearby devices</span>
            <span class="cell-sub">Devices with FileShare on this network</span>
          </span>
          <Icon name="chevron" size={18} />
        </button>
      </div>
      <button type="button" class="btn plain block" onclick={() => onFinish(null)}>Later</button>
    {/if}
  </div>
</div>

<style>
  .onboarding {
    position: fixed;
    inset: 0;
    z-index: 60;
    display: flex;
    flex-direction: column;
    background: var(--bg);
    padding: var(--safe-top) var(--safe-right) var(--safe-bottom) var(--safe-left);
    animation: fade 0.2s var(--ease);
  }

  header {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 12px;
  }

  .spacer {
    width: 36px;
  }

  .dots {
    flex: 1;
    display: flex;
    justify-content: center;
    gap: 6px;
  }

  .dots span {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    background: var(--line);
    transition: background 0.2s, width 0.2s;
  }

  .dots span.on {
    width: 20px;
    background: var(--accent);
  }

  .skip {
    min-width: 36px;
  }

  .body {
    flex: 1;
    overflow-y: auto;
    width: 100%;
    max-width: 460px;
    margin: 0 auto;
    padding: 4vh 20px 24px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .hero {
    align-self: center;
    width: 72px;
    height: 72px;
    border-radius: 999px;
    display: grid;
    place-items: center;
    background: var(--accent-soft);
    color: var(--accent);
  }

  h1 {
    text-align: center;
    font-size: 24px;
    font-weight: 700;
  }

  .lead {
    text-align: center;
    color: var(--text-2);
    margin: 0 0 8px;
  }

  .stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .label {
    font-weight: 600;
    font-size: 14px;
  }

  .name-row {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .name-row .input {
    flex: 1;
  }

  .note {
    font-size: 13px;
    color: var(--text-3);
    margin: 0 0 6px;
  }

  .block {
    width: 100%;
  }

  .cell-sub.mono {
    word-break: break-all;
  }

  .state {
    flex: none;
    width: 26px;
    height: 26px;
    border-radius: 999px;
    display: grid;
    place-items: center;
    background: var(--surface-2);
    color: var(--text-3);
  }

  .state.connected {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .state.unreachable {
    color: var(--danger);
  }

  .spin {
    width: 12px;
    height: 12px;
    border-radius: 999px;
    border: 2px solid currentColor;
    border-right-color: transparent;
    animation: spin 0.8s linear infinite;
  }

  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }

  @keyframes fade {
    from {
      opacity: 0;
    }
  }
</style>
