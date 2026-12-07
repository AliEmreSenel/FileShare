<script lang="ts">
  import { onMount } from 'svelte';
  import { api, pickDestinationFolder } from '../lib/api';
  import type { AppConfig, BlipLevel, GuiStatus } from '../lib/types';

  export let status: GuiStatus | null;
  export let onStatusUpdated: () => Promise<void>;
  export let onNotify: (tone: 'info' | 'success' | 'error', message: string) => void;

  let cfg: AppConfig | null = null;
  let deviceName = '';
  let rendezvousInput = '';
  let saving = false;

  async function loadConfig() {
    try {
      const loaded = await api.getConfig();
      cfg = loaded;
      deviceName = loaded.node.display_name ?? '';
      rendezvousInput = (loaded.discovery.rendezvous_servers ?? []).join(', ');
    } catch (e) {
      onNotify('error', `Could not load settings: ${String(e)}`);
    }
  }

  async function updateKey(key: string, value: unknown, toastMsg?: string) {
    saving = true;
    try {
      cfg = await api.setConfig(key, value);
      await onStatusUpdated();
      if (toastMsg) onNotify('success', toastMsg);
    } catch (e) {
      onNotify('error', `Could not save ${key}: ${String(e)}`);
      await loadConfig();
    } finally {
      saving = false;
    }
  }

  async function saveDeviceName(e: SubmitEvent) {
    e.preventDefault();
    const cleaned = deviceName.trim();
    await updateKey('node.display_name', cleaned ? cleaned : null, 'Device name updated.');
  }

  async function chooseDownloadDir() {
    const current = cfg?.node.download_dir ?? status?.download_dir ?? '';
    const picked = await pickDestinationFolder(current);
    if (picked) {
      await updateKey('node.download_dir', picked, 'Default download folder updated.');
    }
  }

  async function saveRendezvousUrls(e: SubmitEvent) {
    e.preventDefault();
    const urls = rendezvousInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    await updateKey('discovery.rendezvous_servers', urls, 'Rendezvous server URL(s) saved.');
  }

  async function setBlipLevel(level: BlipLevel) {
    if (!cfg) return;
    await updateKey('discovery.blip_level', level);
    if (level === 'off' && cfg.discovery.blip) {
      await updateKey('discovery.blip', false);
    } else if (level !== 'off' && !cfg.discovery.blip) {
      await updateKey('discovery.blip', true);
    }
    onNotify('success', `Blip level set to ${level}.`);
  }

  onMount(() => {
    void loadConfig();
  });
</script>

<div class="view-container">
  <header class="page-header">
    <div>
      <h1 class="page-title">Settings</h1>
      <p class="page-subtitle">
        Configure device identity, discovery visibility, transports, and privacy preferences.
      </p>
    </div>
  </header>

  {#if !cfg}
    <div class="card">Loading settings…</div>
  {:else}
    <section class="card settings-section" aria-labelledby="general-heading">
      <h2 id="general-heading" class="section-title">Device &amp; Storage</h2>

      <form class="field-row" onsubmit={saveDeviceName}>
        <div class="field-meta">
          <label class="field-label" for="device-name-input">Device name</label>
          <p class="field-desc">Shown to nearby peers and contacts in discovery records.</p>
        </div>
        <div class="inline-control">
          <input
            id="device-name-input"
            class="input"
            type="text"
            bind:value={deviceName}
            placeholder="My Device"
          />
          <button type="submit" class="btn" disabled={saving}>Save</button>
        </div>
      </form>

      <div class="divider"></div>

      <div class="field-row">
        <div class="field-meta">
          <div class="field-label">Default download folder</div>
          <p class="field-desc mono path-desc">
            {cfg.node.download_dir || status?.download_dir || 'Default'}
          </p>
        </div>
        <button type="button" class="btn" onclick={chooseDownloadDir}>Change folder…</button>
      </div>
    </section>

    <section class="card settings-section" aria-labelledby="discovery-heading">
      <div>
        <h2 id="discovery-heading" class="section-title">Discovery</h2>
        <p class="field-desc">
          Discovery backends only publish self-signed address hints. Every connection is still
          authenticated end-to-end to your device key.
        </p>
      </div>

      <div class="toggle-item">
        <div class="field-meta">
          <div class="field-label">Rendezvous server</div>
          <p class="field-desc">
            Registers signed reachability records and short-lived pairing codes with your
            configured rendezvous server.
          </p>
        </div>
        <input
          type="checkbox"
          aria-label="Enable rendezvous server discovery"
          checked={cfg.discovery.rendezvous}
          onchange={(e) => updateKey('discovery.rendezvous', e.currentTarget.checked)}
        />
      </div>

      <form class="field-row" onsubmit={saveRendezvousUrls}>
        <div class="field-meta">
          <label class="field-label" for="rendezvous-url-input">Rendezvous server URL</label>
          <p class="field-desc">
            WebSocket endpoint (comma-separated for multiple), e.g.
            <span class="mono">wss://fileshare.example/v2/ws</span>.
          </p>
        </div>
        <div class="inline-control wide">
          <input
            id="rendezvous-url-input"
            class="input mono"
            type="text"
            placeholder="wss://fileshare.example/v2/ws"
            bind:value={rendezvousInput}
          />
          <button type="submit" class="btn" disabled={saving}>Save</button>
        </div>
      </form>

      <div class="toggle-item">
        <div class="field-meta">
          <div class="field-label">Mailbox opt-in (offline store-and-forward)</div>
          <p class="field-desc">
            Allows peers to deposit small sealed envelopes on your rendezvous server while you are
            offline. The server cannot read contents, but learns who deposits for your device ID.
          </p>
        </div>
        <input
          type="checkbox"
          aria-label="Opt in to sealed mailbox"
          checked={Boolean(cfg.discovery.mailbox ?? cfg.gui?.mailbox_opt_in)}
          onchange={(e) => updateKey('discovery.mailbox', e.currentTarget.checked)}
        />
      </div>

      <div class="divider"></div>

      <div class="toggle-item">
        <div class="field-meta">
          <div class="field-label">LAN discovery (mDNS / local broadcast)</div>
          <p class="field-desc">
            Broadcasts your device name and local addresses on the current Wi-Fi or Ethernet subnet
            for fast zero-config nearby transfers.
          </p>
        </div>
        <input
          type="checkbox"
          aria-label="Enable LAN discovery"
          checked={cfg.discovery.lan}
          onchange={(e) => updateKey('discovery.lan', e.currentTarget.checked)}
        />
      </div>

      <div class="toggle-item">
        <div class="field-meta">
          <div class="field-label">BitTorrent Mainline DHT</div>
          <p class="field-desc">
            Publishes encrypted peer lookup hints to the public BitTorrent DHT. No central server is
            needed, though DHT peers can observe IP addresses querying your peer record.
          </p>
        </div>
        <input
          type="checkbox"
          aria-label="Enable Mainline DHT discovery"
          checked={cfg.discovery.mainline}
          onchange={(e) => updateKey('discovery.mainline', e.currentTarget.checked)}
        />
      </div>

      <div class="toggle-item">
        <div class="field-meta">
          <div class="field-label">IPFS Kademlia DHT</div>
          <p class="field-desc">
            Uses the public libp2p Amino Kademlia network to locate peers by device ID without a
            rendezvous server; announces your signed record to public DHT peers.
          </p>
        </div>
        <input
          type="checkbox"
          aria-label="Enable IPFS Kademlia discovery"
          checked={cfg.discovery.kad}
          onchange={(e) => updateKey('discovery.kad', e.currentTarget.checked)}
        />
      </div>

      <div class="toggle-item">
        <div class="field-meta">
          <div class="field-label">Nostr relays</div>
          <p class="field-desc">
            Publishes and fetches signed peer records as ephemeral Nostr events across configured
            public relays. Relays see signed peer records and timestamps, never file contents.
          </p>
        </div>
        <input
          type="checkbox"
          aria-label="Enable Nostr discovery"
          checked={cfg.discovery.nostr}
          onchange={(e) => updateKey('discovery.nostr', e.currentTarget.checked)}
        />
      </div>

      <div class="divider"></div>

      <div class="blip-block">
        <div class="toggle-item">
          <div class="field-meta">
            <div class="field-label">Blip interoperability</div>
            <p class="field-desc">
              Optional interoperability with Blip accounts, signaling, and relays. Disabled by
              default.
            </p>
          </div>
          <input
            type="checkbox"
            aria-label="Enable Blip discovery"
            checked={cfg.discovery.blip}
            onchange={(e) => {
              const on = e.currentTarget.checked;
              void updateKey('discovery.blip', on);
              if (!on) void updateKey('discovery.blip_level', 'off');
              else if (cfg?.discovery.blip_level === 'off') void updateKey('discovery.blip_level', 'signaling');
            }}
          />
        </div>

        <div class="blip-levels" role="radiogroup" aria-label="Blip interoperability level">
          <button
            type="button"
            class="blip-option"
            class:selected={cfg.discovery.blip_level === 'off'}
            onclick={() => setBlipLevel('off')}
          >
            <span class="blip-name">Off</span>
            <span class="blip-explain">No Blip servers contacted and no account data shared.</span>
          </button>
          <button
            type="button"
            class="blip-option"
            class:selected={cfg.discovery.blip_level === 'signaling'}
            onclick={() => setBlipLevel('signaling')}
          >
            <span class="blip-name">Signaling only</span>
            <span class="blip-explain">
              Resolves Blip contacts and exchanges connection candidates; avoids Blip media relays.
            </span>
          </button>
          <button
            type="button"
            class="blip-option"
            class:selected={cfg.discovery.blip_level === 'full'}
            onclick={() => setBlipLevel('full')}
          >
            <span class="blip-name">Full</span>
            <span class="blip-explain">
              Enables Blip discovery, signaling, and Blip relay fallback (still end-to-end encrypted).
            </span>
          </button>
        </div>
      </div>
    </section>

    <section class="card settings-section" aria-labelledby="transports-heading">
      <div>
        <h2 id="transports-heading" class="section-title">Transports</h2>
        <p class="field-desc">
          FileShare tries direct paths first and falls back to relays only when direct links cannot
          connect. In daemon mode, transport changes apply on next daemon restart.
        </p>
      </div>

      <div class="transport-grid">
        <label class="transport-card">
          <input
            type="checkbox"
            checked={cfg.transports.tcp}
            onchange={(e) => updateKey('transports.tcp', e.currentTarget.checked)}
          />
          <div>
            <div class="field-label">TCP</div>
            <div class="field-desc">Direct local &amp; routable TCP streams.</div>
          </div>
        </label>

        <label class="transport-card">
          <input
            type="checkbox"
            checked={cfg.transports.quic}
            onchange={(e) => updateKey('transports.quic', e.currentTarget.checked)}
          />
          <div>
            <div class="field-label">QUIC + ICE hole punching</div>
            <div class="field-desc">Direct UDP NAT traversal across routers.</div>
          </div>
        </label>

        <label class="transport-card">
          <input
            type="checkbox"
            checked={cfg.transports.relay}
            onchange={(e) => updateKey('transports.relay', e.currentTarget.checked)}
          />
          <div>
            <div class="field-label">Rendezvous relay</div>
            <div class="field-desc">Encrypted fallback when peers cannot connect directly.</div>
          </div>
        </label>

        <label class="transport-card">
          <input
            type="checkbox"
            checked={cfg.transports.webrtc}
            onchange={(e) => updateKey('transports.webrtc', e.currentTarget.checked)}
          />
          <div>
            <div class="field-label">WebRTC</div>
            <div class="field-desc">Browser-compatible data channels.</div>
          </div>
        </label>

        <label class="transport-card">
          <input
            type="checkbox"
            checked={cfg.transports.blip}
            onchange={(e) => updateKey('transports.blip', e.currentTarget.checked)}
          />
          <div>
            <div class="field-label">Blip relay</div>
            <div class="field-desc">Uses Blip relays when Blip level is Full.</div>
          </div>
        </label>
      </div>
    </section>

    <section class="card settings-section" aria-labelledby="notif-heading">
      <h2 id="notif-heading" class="section-title">Notifications &amp; Node Info</h2>

      <div class="toggle-item">
        <div class="field-meta">
          <div class="field-label">Incoming offer notifications</div>
          <p class="field-desc">Show a system notification when someone offers you files.</p>
        </div>
        <input
          type="checkbox"
          checked={cfg.gui?.notify_offers ?? true}
          onchange={(e) => updateKey('gui.notify_offers', e.currentTarget.checked)}
        />
      </div>

      <div class="toggle-item">
        <div class="field-meta">
          <div class="field-label">Completion notifications</div>
          <p class="field-desc">Notify when a transfer finishes sending or receiving.</p>
        </div>
        <input
          type="checkbox"
          checked={cfg.gui?.notify_completions ?? true}
          onchange={(e) => updateKey('gui.notify_completions', e.currentTarget.checked)}
        />
      </div>

      {#if status}
        <div class="divider"></div>
        <dl class="diag-grid">
          <div>
            <dt>Backend mode</dt>
            <dd class="mono">{status.mode}</dd>
          </div>
          <div>
            <dt>Fingerprint</dt>
            <dd class="mono">{status.fingerprint}</dd>
          </div>
          <div>
            <dt>Peer ID</dt>
            <dd class="mono">{status.peer_id}</dd>
          </div>
          <div>
            <dt>Listening on</dt>
            <dd class="mono">{status.listen.join(', ') || 'none'}</dd>
          </div>
        </dl>
      {/if}
    </section>
  {/if}
</div>

<style>
  .settings-section {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .section-title {
    margin: 0;
    font-size: 16px;
    font-weight: 650;
  }

  .field-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
  }

  .field-meta {
    flex: 1;
    min-width: 220px;
  }

  .field-label {
    font-size: 13.5px;
    font-weight: 600;
  }

  .field-desc {
    margin: 3px 0 0;
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .path-desc {
    word-break: break-all;
  }

  .inline-control {
    display: flex;
    gap: 8px;
    min-width: 240px;
  }

  .inline-control.wide {
    min-width: 320px;
  }

  .divider {
    height: 1px;
    background: var(--border-subtle);
  }

  .toggle-item {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 16px;
  }

  .toggle-item input[type='checkbox'] {
    width: 18px;
    height: 18px;
    margin-top: 2px;
    accent-color: var(--accent);
    flex-shrink: 0;
  }

  .blip-block {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .blip-levels {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 10px;
  }

  .blip-option {
    text-align: left;
    padding: 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-canvas);
    display: flex;
    flex-direction: column;
    gap: 4px;
    transition: border-color 140ms var(--ease), background-color 140ms var(--ease);
  }

  .blip-option.selected {
    border-color: var(--accent);
    background: var(--accent-soft);
  }

  .blip-name {
    font-size: 13px;
    font-weight: 650;
  }

  .blip-explain {
    font-size: 12px;
    color: var(--text-secondary);
    line-height: 1.4;
  }

  .transport-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px;
  }

  .transport-card {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border-subtle);
    background: var(--bg-canvas);
    cursor: pointer;
  }

  .transport-card input {
    margin-top: 3px;
    width: 16px;
    height: 16px;
    accent-color: var(--accent);
  }

  .diag-grid {
    margin: 0;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
  }

  .diag-grid dt {
    font-size: 11.5px;
    color: var(--text-muted);
    font-weight: 600;
    text-transform: uppercase;
  }

  .diag-grid dd {
    margin: 2px 0 0;
    font-size: 12px;
    word-break: break-all;
  }
</style>
