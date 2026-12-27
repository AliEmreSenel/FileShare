// Development only: a fake backend so the UI renders in a plain browser
// (`vite` dev server, screenshots). Never bundled into the app.
import type { Group, Module, ModuleAction, ModulePerson } from '../lib/types';

const now = Math.floor(Date.now() / 1000);
const file = (index: number, path: string, size: number, done = 0) => ({
  index, path, size, root: '', mime: null, accepted: true, bytes_done: done,
  destination: null, complete: done >= size,
});
const transfer = (o: Record<string, unknown>) => ({
  id: 'a'.repeat(32), role: 'Receiver', peer: 'p1', peer_name: 'Maya', peer_fingerprint: 'k3j2h1',
  peer_verified: false, sas: 'apple-river-stone-maple', status: 'Active', paused_local: false,
  paused_remote: false, message: null, files: [], bytes_total: 0, bytes_done: 0, dest_dir: null,
  paths: [], created_at: now, ...o,
});

const link = { transport: 'quic', remote: '192.168.1.20:41234', relayed: false };

const scenario = new URLSearchParams(location.search).get('mock') ?? 'full';
const empty = scenario === 'empty';

const data: Record<string, unknown> = {
  get_status: {
    peer_id: 'me', fingerprint: 'q7x2-91af', name: 'Ali’s iPhone', listen: [], discovery: [],
    version: '0.2.0', mode: 'embedded', download_dir: '/Users/ali/Documents', state_dir: '/x',
    servers: { set: 1, connected: scenario === 'alone' ? 0 : 1 }, restart: scenario === 'alone',
  },
  list_peers: empty ? [] : [
    { peer: 'p1', name: 'Maya', handle: null, verified: true, auto_accept: false, dest_dir: null, addresses: [], last_seen: now },
    { peer: 'p2', name: 'Work laptop', handle: null, verified: false, auto_accept: true, dest_dir: null, addresses: [], last_seen: now },
    { peer: 'p3', name: 'Jonas', handle: null, verified: false, auto_accept: false, dest_dir: null, addresses: [], last_seen: now },
  ],
  free_space: 12_300_000_000,
  list_nearby_peers: empty ? [] : [
    { peer: 'p2', seq: 1, expires_at: now + 99, name: 'Work laptop', handle: null, addresses: [] },
    { peer: 'p9', seq: 1, expires_at: now + 99, name: 'Living room PC', handle: null, addresses: [] },
  ],
  list_transfers: empty ? [] : [
    transfer({ id: '1'.repeat(32), status: 'AwaitingDecision', peer: 'p3', peer_name: 'Jonas',
      message: 'Holiday photos!', files: [file(0, 'Holiday/IMG_2041.jpg', 3_400_000), file(1, 'Holiday/IMG_2042.jpg', 2_900_000), file(2, 'Holiday/clip.mov', 48_000_000)], bytes_total: 54_300_000 }),
    transfer({ id: 'a'.repeat(32), status: 'AwaitingDecision', peer: 'x4mm2k', peer_name: 'Mum’s new phone', stranger: true,
      files: [file(0, 'Look at this.zip', 91_000_000_000)], bytes_total: 91_000_000_000 }),
    transfer({ id: '2'.repeat(32), role: 'Sender', peer: 'p2', peer_name: 'Work laptop',
      files: [file(0, 'Quarterly report.pdf', 12_000_000, 7_000_000)], bytes_total: 12_000_000, bytes_done: 7_000_000 }),
    transfer({ id: '5'.repeat(32), role: 'Sender', status: 'Offered', peer: 'p1', peer_name: 'Maya',
      files: [file(0, 'Videos/trip.mov', 4_200_000_000), file(1, 'Videos/notes.txt', 2_000)], bytes_total: 4_200_002_000,
      preparing: { bytes_done: 1_700_000_000, bytes_total: 4_200_002_000, files_done: 0, files_total: 2, current: 'Videos/trip.mov' } }),
    ...[
      { peer: 'p1', peer_name: 'Maya', bytes_done: 610_000_000, status: 'Completed' },
      { peer: 'p3', peer_name: 'Jonas', bytes_done: 240_000_000 },
      { peer: 'k7q2zz9', peer_name: 'Elif', status: 'Offered', unheard: true },
    ].map((o, i) => transfer({ id: `${i}`.repeat(32).replace(/^./, 'c'), role: 'Sender', shared: { id: 'f'.repeat(32), others: 0, here: 0 },
      files: [file(0, 'Climbing/day one.mov', 610_000_000, o.bytes_done)], bytes_total: 610_000_000, paths: [link], ...o })),
    transfer({ id: '6'.repeat(32), peer: 'p1', peer_name: 'Maya', shared: { id: 'e'.repeat(32), others: 3, here: 2 },
      files: [file(0, 'Film club/reel.mp4', 310_000_000, 120_000_000)], bytes_total: 310_000_000, bytes_done: 120_000_000, paths: [link] }),
    transfer({ id: '3'.repeat(32), status: 'Completed', peer_name: 'Maya', created_at: now - 300,
      files: [file(0, 'boarding-pass.pdf', 220_000, 220_000)], bytes_total: 220_000, bytes_done: 220_000 }),
    transfer({ id: '4'.repeat(32), role: 'Sender', status: { Failed: { reason: 'connection lost' } }, peer_name: 'Jonas', created_at: now - 900,
      files: [file(0, 'song.mp3', 5_000_000)], bytes_total: 5_000_000 }),
  ],
  get_config: {
    node: { display_name: 'Ali’s iPhone', download_dir: null, max_inflight: 0, keep_partial_on_cancel: false, max_sessions_per_peer: 1, accept_from_contacts: false },
    transports: { tcp: true, tcp_bind: '', quic: true, quic_bind: '', relay: true, webrtc: true },
    discovery: { lan: true, rendezvous: true, rendezvous_servers: ['wss://fs.myc.li'], mainline: true, kad: false, nostr: true, nostr_relays: [] },
    relay: { serve: 'off' },
    mailbox: { enabled: false, max_bytes: 1048576, ttl_secs: 604800 },
    gui: { notify_offers: true, notify_completions: true },
  },
  create_code: { code: '42-orbit-maple', qr_uri: 'fileshare://x', qr_svg: '<svg viewBox="0 0 10 10"><rect width="10" height="10" fill="#000"/></svg>' },
  my_qr: { uri: 'fileshare://me', svg: '<svg viewBox="0 0 10 10"><rect width="10" height="10" fill="#000"/></svg>' },
  peer_sas: 'apple-river-stone-maple',
  take_pending_deep_links: [],
  take_pending_share: [],
  'plugin:dialog|open': ['/Users/ali/Pictures/Holiday/IMG_2041.jpg', 'file:///private/var/mobile/tmp/My%20Notes.txt'],
};

const who = { people: empty ? [] : [['p1', 'p2']], accept: ['p1', 'p2'] };

let groups: Group[] = empty ? [] : [
  { to: 'group://climbing', name: 'Climbing', asks: false, people: [
    { to: 'p1', name: 'Maya', shares: true }, { to: 'p3', name: 'Jonas', shares: false },
    { to: 'p2', name: 'Work laptop', unheard: true }, { to: 'example://deniz', name: 'Deniz' }] },
  { to: 'group://film', name: 'Film club', asks: false, owner: { to: 'p1', name: 'Maya', shares: true }, people: [
    { to: 'k7q2zz9', name: 'Elif', shares: true }, { to: 'm3n8aa1', shares: true }] },
  { to: 'group://choir', name: 'Choir', asks: true, owner: { to: 'p3', name: 'Jonas', shares: true }, people: [
    { to: 'p1', name: 'Maya', shares: true }, { to: 'k7q2zz9', name: 'Elif', shares: true }, { to: 'z8', name: 'Tom', shares: true }] },
];

const action = (o: Partial<ModuleAction>): ModuleAction => ({
  id: '', title: '', detail: '', busy: false, settings: false, on: null, input: null, ...o,
});
const person = (o: Partial<ModulePerson>): ModulePerson => ({
  to: '', name: '', detail: '', online: false, contact: false, peers: [], actions: [], ...o,
});
const module = (o: Partial<Module>, view: Partial<Module['view']>): Module => ({
  id: '', type: 'transfer', name: '', version: '1.0.0', description: '', interface: '1.0', capabilities: ['send', 'receive'], needs: [],
  built_in: false, on: true, uses: [], helper: null,
  ...(o.built_in ? {} : { trusted: false, folders: [], always: true, from: null, newer: null }), ...o,
  view: { problem: null, note: null, people: [], actions: [], ...view },
});
const modules = [
  module(
    { id: 'bluetooth', name: 'Bluetooth', description: 'Any phone or computer with "Send via Bluetooth".', built_in: true },
    {
      people: empty ? [] : [person({ to: 'bluetooth://4C:57:CA:12:34:56', name: 'Galaxy S21', detail: 'Phone · paired' })],
      actions: [
        action({ id: 'look', title: 'Look for devices', detail: 'Phones and computers nearby that take files over Bluetooth' }),
        action({ id: 'receive', title: 'Take files sent over Bluetooth', detail: 'You’re asked before anything is saved.', settings: true, on: false }),
      ],
    },
  ),
  module(
    { id: 'example', name: 'Example', description: 'Sends files to people on example.org.', capabilities: ['send', 'receive', 'pause'], needs: ['internet'] },
    {
      people: empty ? [] : [person({
        to: 'example://deniz', name: 'Deniz', detail: 'Tablet', online: true, contact: true,
        actions: [
          action({ id: 'rename deniz', title: 'Rename', input: { hint: 'Name', kind: 'text' } }),
          action({ id: 'remove deniz', title: 'Remove from Example' }),
        ],
      })],
      actions: [
        action({ id: 'find', title: 'Find', input: { hint: 'Name or email', kind: 'text' } }),
        action({ id: 'sign-in', title: 'Sign in', settings: true, input: { hint: 'Example account email', kind: 'email' } }),
        action({ id: 'relay', title: 'Use its relays', detail: 'When there’s no direct way.', settings: true, on: true }),
      ],
    },
  ),
  module({
    id: 'metadata', type: 'change', name: 'Private photos', description: 'Takes out where and when your photos were taken.',
    capabilities: ['prepare'], needs: ['files', 'folders'], folders: ['/Users/ali/Pictures'], uses: [{ id: 'photos', optional: false }],
    from: 'https://github.com/someone/metadata', newer: '1.2.0',
    helper: { says: 'Reads raw photos with a program of its own.', script: '/home/ali/.local/share/fileshare/modules/metadata/setup.sh', installed: true, busy: false, note: null },
  }, {}),
  module({ id: 'zstd', type: 'change', name: 'Compression', description: 'Sends less of files that get smaller by it, with zstd.', capabilities: ['pack'], built_in: true }, {}),
  module({ id: 'tcp', type: 'transport', name: 'TCP', description: 'Direct connections.', capabilities: ['connect'], built_in: true }, {}),
  module({ id: 'nostr', type: 'discovery', name: 'Nostr', description: 'Finds devices through Nostr relays.', capabilities: ['discover'], built_in: true, on: false }, {}),
];
const says = (name: string, says: string) => ({ name, says });

let cb = 0;
(window as any).__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
(window as any).__TAURI_INTERNALS__ = {
  metadata: { currentWindow: { label: 'main' }, currentWebview: { windowLabel: 'main', label: 'main' } },
  transformCallback: () => ++cb,
  invoke: async (cmd: string, args?: any) => {
    if (cmd === 'call') [cmd, args] = [args.name, args.args];
    if (cmd.startsWith('plugin:event|')) return cb;
    if (cmd === 'claim_picked') return args?.paths ?? [];
    if (cmd === 'call_ext') {
      const method = args?.method;
      if (method === 'module.list') return modules;
      if (method === 'people.list') {
        const peers = data.list_peers as { peer: string; verified: boolean }[];
        const out = who.people.flat();
        const alone = [...peers.map((p) => p.peer), ...modules.flatMap((m) => m.view.people.map((p) => p.to))].filter((w) => !out.includes(w));
        const checked = (to: string) => !peers.some((p) => p.peer === to && !p.verified);
        return [...who.people, ...alone.map((w) => [w])].map((ways) => ({
          accepts: ways.some((w) => who.accept.includes(w)),
          ways: ways.map((to) => ({ to, sure: checked(to) })),
        }));
      }
      if (method.startsWith('people.')) {
        const { ways, way } = args?.params as { ways?: string[]; way?: string };
        const own = ways ?? [way!];
        const others = who.people.map((p) => p.filter((w) => !own.includes(w))).filter((p) => p.length > 0);
        if (method !== 'people.accept') who.people = [own, ...others];
        else {
          const they = who.people.find((p) => p.includes(way!)) ?? [way!];
          who.accept = [...who.accept.filter((w) => !they.includes(w)), ...((args?.params as { accept: boolean }).accept ? they : [])];
        }
        return true;
      }
      if (method === 'groups.list') return structuredClone(groups);
      if (method.startsWith('groups.')) {
        const { group, yes, name, people = [], add = [], remove = [] } = args!.params!;
        const g = groups.find((g) => g.to === group);
        const asked = (to: string) => ({ to, unheard: true });
        if (method === 'groups.create') {
          groups = [...groups, { to: `group://${name}`, name, asks: false, people: people.map(asked) }];
          return { to: `group://${name}` };
        }
        if (method === 'groups.leave' || yes === false) groups = groups.filter((o) => o !== g);
        else if (yes) g!.asks = false;
        else Object.assign(g!, { name: name ?? g!.name, people: [...g!.people.filter((p) => ![...add, ...remove].includes(p.to)), ...add.map(asked)] });
        return true;
      }
      if (method === 'module.can_add') return true;
      if (method === 'module.interface') {
        return {
          types: [
            says('transfer', "Moves files to and from something that isn't FileShare"),
            says('transport', 'Connects FileShare devices'),
            says('discovery', 'Finds FileShare devices'),
            says('change', 'Changes files that are sent or received, or spares sending them'),
          ],
          capabilities: [
            says('send', 'Send files'), says('receive', 'Receive files'), says('pause', 'Pause transfers and go on later'),
            says('connect', 'Connect FileShare devices'), says('discover', 'Find FileShare devices'),
          ],
          needs: [
            says('internet', 'Connect to the internet'), says('files', 'See and change the files you send and receive'),
            says('folders', 'Use the folders you choose for it'),
          ],
        };
      }
      if (method === 'module.act') {
        const { id, action, on } = args!.params!;
        const all = modules.find((p) => p.id === id)!.view.actions;
        for (const a of all) if (a.id === action && on !== undefined) a.on = on;
      }
      if (method === 'module.choose') {
        const { id, ...what } = args!.params!;
        Object.assign(modules.find((p) => p.id === id)!, what);
      }
      if (method === 'module.helper') {
        modules.find((p) => p.id === args!.params!.id)!.helper!.installed = args!.params!.on;
      }
      if (method === 'module.remove') return { removed: true };
      if (method === 'module.fetch') {
        return {
          token: 1, id: 'other', name: 'Other', version: '2.1.0', description: 'Sends files some other way.',
          homepage: 'https://github.com/someone/other', from: 'https://github.com/someone/other/releases/latest', installed: null,
          asks: ['Connect to devices on your network', 'Use Bluetooth'],
          with: [{
            id: 'photos', name: 'Photos', version: '1.0.0', description: 'Reads photos for other modules.',
            from: 'https://github.com/someone/photos', installed: null, asks: [],
          }],
        };
      }
      return null;
    }
    if (cmd === 'get_activity') {
      // A download that ramps up, with bursts of disk writes behind it.
      const n = args?.seconds ?? 60;
      const t0 = Math.floor(Date.now() / 1000) - n;
      const per_second = Array.from({ length: n }, (_, i) => {
        const t = t0 + i;
        const net_in = Math.max(0, 6e6 + 4e6 * Math.sin(t / 7) + 1.5e6 * Math.sin(t / 2.3));
        return {
          net_in,
          net_out: 2e5 + 1.5e5 * Math.abs(Math.sin(t / 5)),
          disk_write: t % 4 === 0 ? net_in * 3.2 : net_in * 0.4,
          disk_read: t % 9 < 3 ? 2.5e7 : 1e5,
        };
      });
      return { per_second, totals: { net_in: 2.1e9, net_out: 3.4e8, disk_read: 4.4e9, disk_write: 2.1e9 }, uptime_secs: 5400 };
    }
    if (cmd === 'transfer_map') {
      const n = 180;
      return {
        total_bytes: 12_000_000, chunks: n,
        done: Array.from({ length: n }, (_, i) => (i < 96 || (i > 120 && i < 128) ? 255 : i === 96 ? 128 : 0)),
        flags: Array.from({ length: n }, (_, i) => (i > 96 && i < 106 ? 1 : i > 120 && i < 124 ? 4 : 0)),
        files: [{ index: 0, offset: 0, size: 12_000_000 }],
        wire_bytes: 3_100_000, raw_bytes: 7_000_000, dedup_bytes: 1_048_576, from_others: 88_000_000, to_others: 41_000_000,
      };
    }
    if (cmd in data) return structuredClone(data[cmd]);
    return null;
  },
};
