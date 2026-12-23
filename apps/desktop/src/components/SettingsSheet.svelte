<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Avatar from './Avatar.svelte';
  import PluginSettings from './PluginSettings.svelte';
  import { api, baseName, isMobile, isWeb, pickDestinationFolder } from '../lib/api';
  import { formatBytes, formatLimit, LIMIT_PRESETS } from '../lib/format';
  import type {
    AppConfig,
    BlipLevel,
    BlipStatus,
    BluetoothStatus,
    ExternalAccountInfo,
    GuiStatus,
    IdentityInfo,
    PeerEntry,
    Plugin,
    QrPayload,
  } from '../lib/types';

  export let status: GuiStatus | null;
  export let blip: BlipStatus | null;
  /** `null` where there can't be any. */
  export let plugins: Plugin[] | null = null;
  export let onPluginsChanged: () => Promise<void> = async () => {};
  export let onBlipChanged: () => Promise<void>;
  export let onStatusChanged: () => Promise<void>;
  export let onOpenRelays: () => void = () => {};
  export let onRunSetup: () => void = () => {};
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;
  export let onClose: () => void;

  let cfg: AppConfig | null = null;
  let name = status?.name ?? '';
  let qr: QrPayload | null = null;
  let restartNeeded = false;
  let identities: IdentityInfo[] = [];
  let newIdentityLabel = '';
  let extAccounts: ExternalAccountInfo[] = [];
  let addingAccount = false;
  let blocked: PeerEntry[] = [];
  /** The identity waiting for "Delete" to be confirmed. */
  let deleting: string | null = null;

  async function refreshBlocked() {
    if (isWeb) return;
    blocked = (await api.listPeers().catch(() => [])).filter((p) => p.blocked && p.peer);
  }

  async function unblock(peer: string) {
    try {
      await api.blockPeer(peer, false);
      await refreshBlocked();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function refreshIdentities() {
    if (isWeb) return;
    const res = await api.identitiesList().catch(() => null);
    identities = res?.identities ?? [];
  }

  async function refreshExtAccounts() {
    if (!blip?.available || isWeb) {
      extAccounts = [];
      return;
    }
    const res = await api.externalAccountsList().catch(() => null);
    extAccounts = res?.accounts ?? [];
  }

  let bt: BluetoothStatus | null = null;
  let btTimer: ReturnType<typeof setInterval> | null = null;

  async function refreshBluetooth() {
    if (isWeb) return;
    bt = await api.bluetoothStatus().catch(() => null);
  }

  onMount(async () => {
    cfg = await api.getConfig().catch(() => null);
    await Promise.all([refreshIdentities(), refreshExtAccounts(), refreshBlocked(), refreshBluetooth()]);
    // Bluetooth follows the switches within a few seconds; show how it went.
    if (bt) btTimer = setInterval(refreshBluetooth, 2000);
  });

  onDestroy(() => {
    if (btTimer) clearInterval(btTimer);
  });

  async function set(key: string, value: unknown, needsRestart = false) {
    try {
      cfg = await api.setConfig(key, value);
      if (needsRestart) restartNeeded = true;
    } catch (e) {
      onNotify('error', `Could not change setting: ${String(e)}`);
    }
  }

  const limitChoices = (cur?: number | null) => [...new Set([...LIMIT_PRESETS, ...(cur ? [cur] : [])])].sort((a, b) => a - b);
  async function setLimit(key: 'node.upload_limit' | 'node.download_limit', v: string) {
    await set(key, v ? Number(v) : null);
    await onStatusChanged();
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
      if (addingAccount && extAccounts.length > 0) {
        await api.externalAccountsRequestCode(email);
      } else {
        await api.blipRequestCode(email);
      }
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
      if (addingAccount && extAccounts.length > 0) {
        await api.externalAccountsLogin(email, code);
      } else {
        await api.blipLogin(code);
      }
      code = '';
      email = '';
      codeSent = false;
      addingAccount = false;
      await onBlipChanged();
      await refreshExtAccounts();
      onNotify('success', 'Signed in to Blip.');
    } catch (err) {
      onNotify('error', String(err));
    } finally {
      busy = false;
    }
  }

  async function logout(accountId?: string) {
    try {
      if (accountId && extAccounts.length > 1) {
        await api.externalAccountsLogout(accountId);
      } else {
        await api.blipLogout();
      }
      await onBlipChanged();
      await refreshExtAccounts();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function setDefaultExtAccount(accountId: string) {
    try {
      await api.externalAccountsSetDefault(accountId);
      await onBlipChanged();
      await refreshExtAccounts();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function setBlipLevel(level: BlipLevel) {
    try {
      blip = await api.blipSetLevel(level);
      await onBlipChanged();
      await refreshExtAccounts();
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function createIdentity(e: SubmitEvent) {
    e.preventDefault();
    const label = newIdentityLabel.trim();
    if (!label) return;
    busy = true;
    try {
      await api.identitiesCreate(label);
      newIdentityLabel = '';
      await refreshIdentities();
      onNotify('success', `Created identity "${label}".`);
    } catch (err) {
      onNotify('error', String(err));
    } finally {
      busy = false;
    }
  }

  async function setDefaultIdentity(slug: string) {
    try {
      await api.identitiesSetDefault(slug);
      await refreshIdentities();
      restartNeeded = true;
    } catch (e) {
      onNotify('error', String(e));
    }
  }

  async function deleteIdentity(slug: string) {
    deleting = null;
    try {
      await api.identitiesDelete(slug);
      await refreshIdentities();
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
    <h3 class="group-title">Blip interoperability</h3>
    <div class="group">
      <div class="cell">
        <span class="cell-main">
          <span class="cell-title">Interop mode</span>
          <span class="cell-sub">LAN only uses direct Wi-Fi; Full also uses Blip relays</span>
        </span>
        <div class="segmented" role="group" aria-label="Blip interoperability level">
          {#each [['off', 'Off'], ['signaling', 'LAN only'], ['full', 'Full']] as [lvl, lbl]}
            <button
              type="button"
              class:active={blip.level === lvl}
              onclick={() => setBlipLevel(lvl as BlipLevel)}
            >
              {lbl}
            </button>
          {/each}
        </div>
      </div>
      {#if extAccounts.length > 0 && !addingAccount}
        {#each extAccounts as acct (acct.id)}
          <div class="cell">
            <span class="cell-main">
              <span class="cell-title">
                {acct.email || acct.user_id}
                {acct.is_default ? ' · Default' : ''}
              </span>
              <span class="cell-sub" class:error={acct.needs_reauth}>
                {acct.needs_reauth
                  ? 'Session expired — sign in again'
                  : acct.connected
                    ? 'Connected'
                    : blip.level === 'off'
                      ? 'Turned off'
                      : 'Connecting…'}
              </span>
            </span>
            {#if !acct.is_default}
              <button type="button" class="btn plain" onclick={() => setDefaultExtAccount(acct.id)}>
                Default
              </button>
            {/if}
            <button type="button" class="btn" onclick={() => logout(acct.id)}>Sign out</button>
          </div>
        {/each}
        <button type="button" class="cell" onclick={() => (addingAccount = true)}>
          <span class="cell-main"><span class="cell-title">Add another account…</span></span>
          <span class="btn plain">Add</span>
        </button>
      {:else if blip.logged_in && !addingAccount}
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
          <button type="button" class="btn" onclick={() => logout()}>Sign out</button>
        </div>
      {:else if !codeSent}
        <form class="cell form" onsubmit={requestCode}>
          <input class="input" type="email" placeholder="Blip account email" autocapitalize="off" bind:value={email} />
          <button type="submit" class="btn primary" disabled={busy || !email.includes('@')}>Next</button>
          {#if addingAccount}
            <button type="button" class="btn plain" onclick={() => (addingAccount = false)}>Cancel</button>
          {/if}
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

  {#if !isWeb && identities.length > 0}
    <h3 class="group-title">Identities ({identities.length})</h3>
    <div class="group">
      {#each identities as id (id.slug)}
        {#if deleting === id.slug}
          <div class="cell confirm">
            <span class="cell-main">
              <span class="cell-title">Delete {id.label}?</span>
              <span class="cell-sub">Its key is erased for good. Contacts who know you as {id.label} can't reach you as it again.</span>
            </span>
            <button type="button" class="btn" onclick={() => (deleting = null)}>Keep</button>
            <button type="button" class="btn danger" onclick={() => deleteIdentity(id.slug)}>Delete</button>
          </div>
        {:else}
          <div class="cell">
            <span class="cell-main">
              <span class="cell-title">{id.label} {id.is_default ? '· Default' : ''}</span>
              <span class="cell-sub mono">{id.slug} · {id.fingerprint}</span>
            </span>
            {#if !id.is_default}
              <button type="button" class="btn plain" onclick={() => setDefaultIdentity(id.slug)}>
                Default
              </button>
              <button type="button" class="btn plain" onclick={() => (deleting = id.slug)}>
                Delete
              </button>
            {/if}
          </div>
        {/if}
      {/each}
      <form class="cell form" onsubmit={createIdentity}>
        <input class="input" placeholder="New identity name (e.g. Work)" bind:value={newIdentityLabel} />
        <button type="submit" class="btn" disabled={busy || !newIdentityLabel.trim()}>Add</button>
      </form>
    </div>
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
    {#if isWeb && cfg?.discovery}
      <div class="cell column">
        <span class="cell-title">Servers</span>
        <span class="cell-sub">FileShare servers to use, in order of preference. Codes you create live on the first one that answers.</span>
        <input
          class="input mono"
          placeholder="fs.example.org, other.example.net"
          value={cfg.discovery.rendezvous_servers.join(', ')}
          onchange={(e) =>
            set(
              'discovery.rendezvous_servers',
              e.currentTarget.value.split(',').map((s) => s.trim()).filter(Boolean)
            )}
        />
      </div>
    {/if}
    {#if !isWeb}
      <button type="button" class="cell" onclick={onOpenRelays}>
        <span class="cell-main">
          <span class="cell-title">Relays & passes</span>
          <span class="cell-sub">Discover relays, manage groups, star preferred relays, and issue passes</span>
        </span>
        <span class="btn plain">Open</span>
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
    {#if cfg?.mailbox}
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">Deliver to people who are offline</span>
          <span class="cell-sub">
            {cfg.discovery.rendezvous_servers.length === 0
              ? 'Needs a FileShare server (Advanced → Servers).'
              : `Files up to ${formatBytes(cfg.mailbox.max_bytes)} wait on your FileShare server, sealed so only they can open them, until their device picks them up.`}
          </span>
        </span>
        <span class="switch">
          <input
            type="checkbox"
            disabled={cfg.discovery.rendezvous_servers.length === 0 && !cfg.mailbox.enabled}
            checked={cfg.mailbox.enabled}
            onchange={(e) => set('mailbox.enabled', e.currentTarget.checked)}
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
      <label class="cell">
        <span class="cell-main"><span class="cell-title">Notify me about transfers</span></span>
        <span class="switch">
          <input type="checkbox" checked={cfg.gui.notify_completions} onchange={(e) => set('gui.notify_completions', e.currentTarget.checked)} />
          <span></span>
        </span>
      </label>
    {/if}
  </div>

  {#if bt && cfg && (bt.discovery || bt.files)}
    <h3 class="group-title">Bluetooth</h3>
    <div class="group">
      {#if bt.discovery}
        <label class="cell">
          <span class="cell-main">
            <span class="cell-title">Find FileShare devices over Bluetooth</span>
            <span class="cell-sub">
              {#if cfg.discovery.bluetooth && bt.discovery_problem}
                <b>{bt.discovery_problem}</b>
              {:else}
                Finds them nearby even without Wi-Fi. Anyone nearby can see this device's name.
              {/if}
            </span>
          </span>
          <span class="switch">
            <input
              type="checkbox"
              checked={Boolean(cfg.discovery.bluetooth)}
              onchange={(e) => set('discovery.bluetooth', e.currentTarget.checked)}
            />
            <span></span>
          </span>
        </label>
      {/if}
      {#if bt.files && cfg.bluetooth}
        <label class="cell">
          <span class="cell-main">
            <span class="cell-title">Take files sent over Bluetooth</span>
            <span class="cell-sub">
              {#if cfg.bluetooth.receive && bt.receive_problem}
                <b>{bt.receive_problem}</b>
              {:else}
                Any phone or computer can "Send via Bluetooth" to this one. You're asked before anything is saved.
              {/if}
            </span>
          </span>
          <span class="switch">
            <input
              type="checkbox"
              checked={cfg.bluetooth.receive}
              onchange={(e) => set('bluetooth.receive', e.currentTarget.checked)}
            />
            <span></span>
          </span>
        </label>
      {/if}
    </div>
  {/if}

  {#if plugins}
    <PluginSettings {plugins} onChanged={onPluginsChanged} {onNotify} />
  {/if}

  {#if blocked.length > 0}
    <h3 class="group-title">Blocked devices</h3>
    <div class="group">
      {#each blocked as p (p.peer)}
        <div class="cell">
          <span class="cell-main">
            <span class="cell-title">{p.name?.trim() || `Device ${(p.peer ?? '').slice(0, 6)}`}</span>
            <span class="cell-sub">Can't connect or send you anything</span>
          </span>
          <button type="button" class="btn plain" onclick={() => unblock(p.peer!)}>Unblock</button>
        </div>
      {/each}
    </div>
  {/if}

  {#if cfg?.node && cfg.node.pause_on_metered !== undefined}
    <h3 class="group-title">Network and speed</h3>
    <div class="group">
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">Wait for Wi-Fi</span>
          <span class="cell-sub">
            Hold transfers on mobile data and other metered networks. You can still let one continue.
            {#if status?.metered}<b>You're on a metered network now.</b>{/if}
          </span>
        </span>
        <span class="switch">
          <input type="checkbox" checked={cfg.node.pause_on_metered} onchange={(e) => set('node.pause_on_metered', e.currentTarget.checked)} />
          <span></span>
        </span>
      </label>
      <label class="cell">
        <span class="cell-main">
          <span class="cell-title">This network is metered</span>
          <span class="cell-sub">Automatic asks your system{isMobile ? '' : ' (not available on macOS)'}</span>
        </span>
        <select class="input" style="width:auto" value={cfg.node.metered ?? 'auto'} onchange={(e) => set('node.metered', e.currentTarget.value)}>
          <option value="auto">Automatic</option>
          <option value="always">Always</option>
          <option value="never">Never</option>
        </select>
      </label>
      {#each [['node.upload_limit', 'Upload limit', cfg.node.upload_limit], ['node.download_limit', 'Download limit', cfg.node.download_limit]] as [key, title, cur]}
        <label class="cell">
          <span class="cell-main">
            <span class="cell-title">{title}</span>
            <span class="cell-sub">For everything, across all devices and identities</span>
          </span>
          <select class="input" style="width:auto" value={cur ? String(cur) : ''} onchange={(e) => setLimit(key as 'node.upload_limit', e.currentTarget.value)}>
            <option value="">No limit</option>
            {#each limitChoices(cur as number | null) as l}<option value={String(l)}>{formatLimit(l)}</option>{/each}
          </select>
        </label>
      {/each}
    </div>
  {/if}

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
        <label class="cell">
          <span class="cell-main">
            <span class="cell-title">Compress chunks (zstd)</span>
            <span class="cell-sub">Shrink compressible data when both devices support it</span>
          </span>
          <span class="switch">
            <input
              type="checkbox"
              checked={cfg.node?.compress ?? true}
              onchange={(e) => set('node.compress', e.currentTarget.checked, true)}
            />
            <span></span>
          </span>
        </label>
        <label class="cell">
          <span class="cell-main">
            <span class="cell-title">Deduplicate chunks</span>
            <span class="cell-sub">Reuse identical chunks locally instead of sending twice</span>
          </span>
          <span class="switch">
            <input
              type="checkbox"
              checked={cfg.node?.dedup ?? true}
              onchange={(e) => set('node.dedup', e.currentTarget.checked, true)}
            />
            <span></span>
          </span>
        </label>
        <label class="cell">
          <span class="cell-main">
            <span class="cell-title">Chunking mode</span>
            <span class="cell-sub">FastCDC deduplicates shifted inserts</span>
          </span>
          <select
            class="input"
            style="width:auto"
            value={cfg.node?.chunking ?? 'fixed'}
            onchange={(e) => set('node.chunking', e.currentTarget.value, true)}
          >
            <option value="fixed">Fixed (v2)</option>
            <option value="cdc">FastCDC (v3)</option>
          </select>
        </label>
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

  <button type="button" class="btn plain setup-again" onclick={onRunSetup}>Run first-time setup again</button>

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

  .confirm {
    flex-wrap: wrap;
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

  .setup-again {
    display: block;
    margin: 20px auto 0;
  }

  .version {
    text-align: center;
    font-size: 12px;
    margin: 20px 0 4px;
  }

  .segmented {
    display: inline-flex;
    background: var(--surface-2);
    border-radius: 999px;
    padding: 2px;
    gap: 2px;
  }

  .segmented button {
    border: none;
    background: transparent;
    padding: 5px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-2);
  }

  .segmented button.active {
    background: var(--accent);
    color: var(--accent-ink);
  }
</style>
