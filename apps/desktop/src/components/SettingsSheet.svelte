<script lang="ts">
  import { onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Avatar from './Avatar.svelte';
  import { api, baseName, isMobile, isWeb, pickDestinationFolder } from '../lib/api';
  import type { AppConfig, BlipStatus, GuiStatus, QrPayload } from '../lib/types';

  export let status: GuiStatus | null;
  export let blip: BlipStatus | null;
  export let onBlipChanged: () => Promise<void>;
  export let onStatusChanged: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onClose: () => void;

  let cfg: AppConfig | null = null;
  let name = status?.name ?? '';
  let qr: QrPayload | null = null;
  let restartNeeded = false;

  onMount(async () => {
    cfg = await api.getConfig().catch(() => null);
  });

  async function set(key: string, value: unknown, needsRestart = false) {
    try {
      cfg = await api.setConfig(key, value);
      if (needsRestart) restartNeeded = true;
    } catch (e) {
      onNotify('error', `Could not change setting: ${String(e)}`);
    }
  }

  async function saveName() {
    const n = name.trim();
    if (n === (status?.name ?? '')) return;
    await set('node.display_name', n || null, true);
    await onStatusChanged();
  }

  async function toggleQr() {
    qr = qr ? null : await api.myQr().catch(() => null);
  }

  async function changeDownloads() {
    const picked = await pickDestinationFolder(status?.download_dir);
    if (picked) {
      await set('node.download_dir', picked);
      await onStatusChanged();
    }
  }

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
      code = '';
      codeSent = false;
      await onBlipChanged();
      onNotify('success', 'Signed in to Blip.');
    } catch (err) {
      onNotify('error', String(err));
    } finally {
      busy = false;
    }
  }

  async function logout() {
    try {
      await api.blipLogout();
      await onBlipChanged();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  const discovery: [keyof AppConfig['discovery'], string, string][] = [
    ['lan', 'Local network', 'Find devices on the same Wi-Fi'],
    ['rendezvous', 'FileShare server', 'Reach people anywhere through the server'],
    ['mainline', 'BitTorrent DHT', 'Find contacts without the server'],
    ['kad', 'IPFS DHT', 'Find contacts without the server'],
    ['nostr', 'Nostr relays', 'Find contacts without the server'],
  ];
  const transports: [keyof AppConfig['transports'], string][] = [
    ['tcp', 'Direct TCP'],
    ['quic', 'Direct QUIC (with NAT traversal)'],
    ['webrtc', 'WebRTC (browsers)'],
    ['relay', 'Relays when nothing else works'],
  ];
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
      <button type="button" class="btn plain" onclick={() => navigator.clipboard?.writeText(qr!.uri)}>
        Copy link
      </button>
    {/if}
  </div>

  {#if restartNeeded}
    <p class="restart">Some changes apply the next time FileShare starts.</p>
  {/if}

  {#if blip?.available}
    <h3 class="group-title">Blip account</h3>
    <div class="group">
      {#if blip.logged_in}
        <div class="cell">
          <span class="cell-main">
            <span class="cell-title">{blip.email ?? 'Signed in'}</span>
            <span class="cell-sub" class:error={!blip.connected && blip.last_error}>
              {blip.level === 'off'
                ? 'Turned off'
                : blip.connected
                  ? 'Connected'
                  : blip.last_error
                    ? `Can't reach Blip: ${blip.last_error}. Retrying…`
                    : 'Connecting…'}
            </span>
          </span>
          <button type="button" class="btn" onclick={logout}>Sign out</button>
        </div>
      {:else if !codeSent}
        <form class="cell form" onsubmit={requestCode}>
          <input class="input" type="email" placeholder="Blip account email" autocapitalize="off" bind:value={email} />
          <button type="submit" class="btn primary" disabled={busy || !email.includes('@')}>Next</button>
        </form>
      {:else}
        <form class="cell form" onsubmit={login}>
          <input class="input" inputmode="numeric" autocomplete="one-time-code" placeholder="Code from the email" bind:value={code} />
          <button type="submit" class="btn primary" disabled={busy || !code.trim()}>Sign in</button>
        </form>
      {/if}
    </div>
    <p class="group-note">
      {blip.logged_in
        ? 'Your Blip contacts appear in your list. Add more with + → Find on Blip.'
        : 'Send to and receive from people who use Blip.'}
    </p>
  {/if}

  <h3 class="group-title">This device</h3>
  <div class="group">
    {#if !isMobile && !isWeb && status}
      <button type="button" class="cell" onclick={changeDownloads}>
        <span class="cell-main">
          <span class="cell-title">Save files to</span>
          <span class="cell-sub">{baseName(status.download_dir)}</span>
        </span>
        <span class="btn plain">Change</span>
      </button>
    {/if}
    {#if cfg?.relay}
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">Act as a relay</span>
          <span class="cell-sub">Pass along transfers for people you trust when they can't connect directly</span>
        </span>
        <span class="switch">
          <input
            type="checkbox"
            checked={cfg.relay.serve !== 'off'}
            onchange={(e) => set('relay.serve', e.currentTarget.checked ? 'auto' : 'off', true)}
          />
          <span></span>
        </span>
      </label>
    {/if}
    {#if cfg?.gui}
      <label class="cell">
        <span class="cell-main"><span class="cell-title">Notify me of incoming files</span></span>
        <span class="switch">
          <input type="checkbox" checked={cfg.gui.notify_offers} onchange={(e) => set('gui.notify_offers', e.currentTarget.checked)} />
          <span></span>
        </span>
      </label>
    {/if}
  </div>

  {#if cfg?.discovery && cfg?.transports}
    <details>
      <summary class="group-title">Advanced</summary>
      <div class="group">
        {#each discovery as [key, title, sub]}
          <label class="cell">
            <span class="cell-main">
              <span class="cell-title">{title}</span>
              <span class="cell-sub">{sub}</span>
            </span>
            <span class="switch">
              <input
                type="checkbox"
                checked={Boolean(cfg.discovery[key])}
                onchange={(e) => set(`discovery.${key}`, e.currentTarget.checked, true)}
              />
              <span></span>
            </span>
          </label>
        {/each}
      </div>
      <div class="group">
        {#each transports as [key, title]}
          <label class="cell">
            <span class="cell-main"><span class="cell-title">{title}</span></span>
            <span class="switch">
              <input
                type="checkbox"
                checked={Boolean(cfg.transports[key])}
                onchange={(e) => set(`transports.${key}`, e.currentTarget.checked, true)}
              />
              <span></span>
            </span>
          </label>
        {/each}
      </div>
      <div class="group">
        <div class="cell column">
          <span class="cell-title">Servers</span>
          <input
            class="input mono"
            value={cfg.discovery.rendezvous_servers.join(', ')}
            onchange={(e) =>
              set(
                'discovery.rendezvous_servers',
                e.currentTarget.value.split(',').map((s) => s.trim()).filter(Boolean),
                true
              )}
          />
        </div>
      </div>
    </details>
  {/if}

  <p class="version muted">
    {isWeb
      ? 'FileShare in the browser. Keep this tab open to receive files; downloads resume if it closes. This browser holds your device key: clearing its site data makes this a new device, so install the app if you want one that lasts.'
      : `FileShare ${status?.version ?? ''}`}
  </p>
</Sheet>

<style>
  .cell-sub.error {
    color: var(--danger);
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
    margin: 8px 0 0;
    padding: 10px 14px;
    border-radius: 12px;
    background: var(--accent-soft);
    font-size: 14px;
  }

  .form {
    gap: 8px;
  }

  .form .input {
    flex: 1;
  }

  .column {
    flex-direction: column;
    align-items: stretch;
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

  .version {
    text-align: center;
    font-size: 12px;
    margin: 20px 0 4px;
  }
</style>
