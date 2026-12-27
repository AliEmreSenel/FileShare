<script lang="ts">
  import { onDestroy, onMount, tick } from 'svelte';
  import { apart, describeFiles, plain } from './lib/format';
  import Avatar from './components/Avatar.svelte';
  import Icon from './components/Icon.svelte';
  import DropTray from './components/DropTray.svelte';
  import Stage from './components/Stage.svelte';
  import TransferRow from './components/TransferRow.svelte';
  import TogetherRow from './components/TogetherRow.svelte';
  import InviteRow from './components/InviteRow.svelte';
  import GroupSheet from './components/GroupSheet.svelte';
  import OfferSheet from './components/OfferSheet.svelte';
  import SendSheet from './components/SendSheet.svelte';
  import AddSheet from './components/AddSheet.svelte';
  import PersonSheet from './components/PersonSheet.svelte';
  import SettingsSheet from './components/SettingsSheet.svelte';
  import RelaysSheet from './components/RelaysSheet.svelte';
  import ActivitySheet from './components/ActivitySheet.svelte';
  import ToastStack from './components/ToastStack.svelte';
  import Onboarding from './components/Onboarding.svelte';
  import { ONBOARDED_KEY, shouldOnboard } from './lib/onboarding';
  import ModuleActions from './components/ModuleActions.svelte';
  import { again, slowed, Transfers } from './lib/live';
  import { backCloses, steady } from './lib/page';
  import { cutOff, linkedBy, modules, peerLabel, unnamed, unsaved } from './lib/via';
  import { asPerson, bundles, everyoneIn, newIn, isLive, nameIn, type Bundle } from './lib/groups';
  import { isKeyed, named, networks, people as known, through, together } from './lib/people';
  import {
    api,
    baseName,
    canPickFolder,
    listenBackendEvents,
    listenConnection,
    listenDeepLinks,
    listenShared,
    listenDragDrop,
    listenTraySend,
    listenOpenOffer,
    pickFilesOrFolders,
  } from './lib/api';
  import type {
    BackendEvent,
    ConnectionState,
    Group,
    GuiStatus,
    PeerEntry,
    PeerRecord,
    Person,
    Known,
    ModuleAction,
    SpeedSample,
    ToastItem,
    TransferSummary,
  } from './lib/types';

  let status: GuiStatus | null = null;
  let peers: PeerEntry[] = [];
  let nearby: PeerRecord[] = [];
  let who: Known[] = [];
  let groups: Group[] = [];
  let moduleTimer: ReturnType<typeof setTimeout> | undefined;
  const held = new Transfers(() => api.listTransfers());
  let listed: TransferSummary[] = [];
  /** To show. What isn't drawn yet is in `held`. */
  $: transfers = named(listed, $known);
  /** Events come many at a time, and working out a long list takes a while:
   * it's done once for all of them, and five times as long nothing. */
  let due = false;
  let took = 0;
  function show() {
    if (due) return;
    due = true;
    setTimeout(async () => {
      due = false;
      const began = performance.now();
      listed = held.all;
      await tick();
      took = performance.now() - began;
    }, took * 5);
  }
  let speeds: Record<string, SpeedSample> = {};
  /** Transfers that landed while you watched: their row celebrates once. */
  let landed = new Set<string>();
  /** The connection to `fileshared`, when it isn't fine. */
  let connection: Exclude<ConnectionState, 'back'> | null = null;

  /** What the user picked. `going`: some of it is being sent. */
  type Unsent = { paths: string[]; to: Person | null; message?: string; going?: object };

  let sheet:
    | ({ kind: 'send' } & Unsent)
    | { kind: 'add'; start?: 'menu' | 'mycode' | 'enter' | 'nearby' }
    | { kind: 'settings' }
    | { kind: 'relays' }
    | { kind: 'activity' }
    | { kind: 'contact'; person: Person }
    /** `to` is null for a new one. */
    | { kind: 'group'; to: string | null }
    | { kind: 'offer'; id: string }
    | null = null;

  let onboarding = false;
  /** What's wrong is more important. */
  $: setup = onboarding && !connection;
  $: trouble = !connection ? null : typeof connection === 'object' ? connection.stopped : TROUBLE[connection];
  const TROUBLE = {
    lost: "Lost the connection to FileShare's background service. Reconnecting…",
    asleep: "The other tab with FileShare is asleep and doesn't let go of it. Go to that tab, or close it.",
    elsewhere: "FileShare is open in another tab. Files you're sending from there stop if you use it here.",
    unavailable: "FileShare's background service stopped and couldn't be started again.",
  };
  /** It doesn't run here, so nothing can be done here. */
  $: away = connection !== null && connection !== 'lost';
  $: if (away) {
    if (sheet?.kind === 'send') unsent = sheet;
    sheet = null;
    dragging = false;
  }
  /** Something lies over the page: it can't be reached, also not with the
   * keyboard or a screen reader. Then the focus goes back to where it was. */
  $: covered = sheet !== null || setup;
  let focused: HTMLElement | null = null;
  $: cover(covered);
  async function cover(covered: boolean) {
    if (covered) {
      focused ??= document.activeElement as HTMLElement | null;
    } else if (focused) {
      const back = focused;
      focused = null;
      await tick();
      back.focus();
    }
  }

  function finishOnboarding(add: 'mycode' | 'enter' | 'nearby' | null) {
    try {
      localStorage.setItem(ONBOARDED_KEY, '1');
    } catch {
      // Private browsing: it shows again next time, nothing worse.
    }
    onboarding = false;
    step = 0;
    if (add) sheet = { kind: 'add', start: add };
  }

  let dragging = false;
  let dragOver: string | null = null;
  let toasts: ToastItem[] = [];
  let nextToast = 1;
  let unsubs: (() => void)[] = [];
  let timer: ReturnType<typeof setInterval> | null = null;

  /** What went wrong stays until it's closed, unless there's too much of it. */
  function notify(tone: ToastItem['tone'], message: string) {
    const id = nextToast++;
    toasts = [...toasts, { id, tone, message }].slice(-4);
    if (tone !== 'error') setTimeout(() => (toasts = toasts.filter((t) => t.id !== id)), 4500);
  }

  // ---- people -------------------------------------------------------------

  function deviceName(p: PeerEntry): string {
    return p.name?.trim() || p.handle || unnamed(p.peer);
  }

  $: fromModules = $modules.flatMap((of) =>
    of.view.people.map<Person>((d) => ({
      key: d.to,
      way: d.to,
      kind: 'module',
      name: d.name,
      online: d.online,
      verified: false,
      module: { ...d, of },
    })),
  );
  $: people = buildPeople(peers, nearby, fromModules, online, who);
  $: $known = people;

  function buildPeople(
    peers: PeerEntry[],
    nearby: PeerRecord[],
    fromModules: Person[],
    online: Set<string>,
    who: Known[]
  ): Person[] {
    const near = new Set(nearby.map((r) => r.peer));
    const out = fromModules.filter((p) => p.module?.contact);
    for (const p of peers) {
      const key = p.peer ?? p.handle;
      if (!key || p.blocked || p.added === false) continue;
      out.push({
        key: `dev:${key}`,
        way: key,
        kind: 'device',
        name: deviceName(p),
        online: !!p.peer && (online.has(p.peer) || near.has(p.peer)),
        verified: p.verified,
        peer: p,
      });
    }
    return together(out, who).sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name));
  }

  $: added = new Set(peers.flatMap((p) => (p.peer && p.added !== false ? [p.peer] : [])));
  $: newNearby = nearby.filter((r) => !added.has(r.peer) && r.peer !== status?.peer_id && !linkedBy(r.peer, $modules));
  $: nearbyPeople = newNearby.map<Person>((r) => ({
    key: `near:${r.peer}`,
    way: r.peer,
    kind: 'nearby',
    name: r.name || 'Unnamed device',
    online: true,
    verified: false,
    record: r,
  }));
  /** What each module has under its own name. */
  $: sections = $modules
    .map(({ id, name, built_in, view }) => ({
      id,
      name,
      people: fromModules.filter((p) => p.module?.of.id === id && !p.module.contact),
      actions: view.actions.filter((a) => !a.settings),
      notes: [view.problem, view.note].filter((n): n is string => !!n),
      built_in,
    }))
    // One that came with FileShare only shows when it's of use.
    .filter((s) => s.people.length + s.actions.length > 0 || (!s.built_in && s.notes.length > 0));

  $: groupPeople = groups.filter((g) => !g.asks).map((g) => asPerson(g, people));
  $: invites = groups.filter((g) => g.asks);

  function about(p: Person): string {
    if (p.group) {
      const n = everyoneIn(p.group).length;
      const fresh = newIn(p.group).length;
      return `Group · ${n} ${n === 1 ? 'person' : 'people'}${fresh > 0 ? `, ${fresh} new` : ''}`;
    }
    if (p.ways) return networks(p);
    if (p.module) {
      const via = p.module.peers.length > 0 ? `FileShare over ${p.module.of.name}` : p.module.of.name;
      const detail = p.module.detail;
      return p.module.contact ? [detail, via].filter(Boolean).join(' · ') : detail;
    }
    if (p.kind === 'nearby') return 'Not a contact yet';
    return `${p.online ? 'Online' : 'Device'} · ${p.verified ? 'verified' : 'not verified'}`;
  }
  /** There's something to show about them. */
  const hasMore = (p: Person) => p.kind === 'device' || p.kind === 'group' || !!p.module?.contact || !!p.module?.actions.length;
  const showAbout = (p: Person) => (sheet = p.group ? { kind: 'group', to: p.key } : { kind: 'contact', person: p });
  $: everyone = [...people, ...groupPeople, ...nearbyPeople, ...sections.flatMap((s) => s.people)];
  $: lists = { people, groupPeople, nearbyPeople, sections, everyone };
  /** What the window lists. It stays as it was while files are dragged: nobody
   * may move, or the drop goes to someone else. */
  let shown: typeof lists;
  $: if (!dragging) shown = lists;

  // ---- transfers ----------------------------------------------------------

  $: all = bundles(transfers);
  $: live = all.filter((b) => b.all.some(isLive));
  /** For who can't see the row that appears, or the line at the top. */
  $: tell([
    ...(trouble ? [{ id: trouble, what: () => trouble! }] : []),
    ...($cutOff ? [{ id: CUT_OFF, what: () => CUT_OFF }] : []),
    ...transfers
      .filter((t) => t.status === 'AwaitingDecision')
      .map((t) => ({ id: t.id, what: () => `${apart(peerLabel(t, $modules))} wants to send you ${describeFiles(t)}.` })),
    ...invites.map((g) => ({ id: g.to, what: () => `${apart(nameIn(g.owner!))} invites you to the group ${apart(g.name)}.` })),
  ]);
  let said = '';
  let told = new Set<string>();
  function tell(all: { id: string; what: () => string }[]) {
    const fresh = all.filter((a) => !told.has(a.id));
    if (fresh.length > 0) said = fresh.map((a) => a.what()).join(' ');
    else if (all.length === 0) said = '';
    told = new Set(all.map((a) => a.id));
  }
  $: busy = live.length + invites.length > 0;
  $: over = all.filter((b) => !b.all.some(isLive)).sort((a, b) => b.all[0].created_at - a.all[0].created_at);
  let most = 8;
  $: recent = over.slice(0, most);
  // Whom a module no longer has can't be shown.
  $: if (sheet?.kind === 'contact') {
    const { key } = sheet.person;
    const now = everyone.find(isKeyed(key));
    if (!now) sheet = null;
    else if (now !== sheet.person) sheet = { kind: 'contact', person: now };
  }
  $: groupOpen = sheet?.kind === 'group' ? (groups.find((g) => g.to === (sheet as { to: string | null }).to) ?? null) : null;
  $: offerOpen = sheet?.kind === 'offer' ? transfers.find((t) => t.id === (sheet as { id: string }).id) : undefined;
  // How far each of its files is, and all of them if there are many, is only
  // asked for while they're shown.
  $: openId = offerOpen?.id;
  $: if (openId) void refresh(openId);
  $: if (offerOpen?.short) void refresh(offerOpen.id);
  $: closeGone(transfers, groups);
  /** It was withdrawn, or taken off the list elsewhere. Or the group ended. */
  function closeGone(all: TransferSummary[], groups: Group[]) {
    if (sheet?.kind === 'offer' && !all.some((t) => t.id === (sheet as { id: string }).id)) sheet = null;
    if (sheet?.kind === 'group' && sheet.to && !groups.some((g) => g.to === (sheet as { to: string }).to)) sheet = null;
  }

  function upsert(t: TransferSummary) {
    const before = held.get(t.id)?.status;
    if (!held.put(t)) return;
    show();
    if (before === 'Active' && t.status === 'Completed') celebrate(t.id);
    if (t.status === 'Active') sample(t.id, t.bytes_done);
    else forget(t.id);
  }

  async function loadTransfers() {
    await held.load();
    listed = held.all;
  }

  // Which of its files are there by now. With many it takes a while to tell,
  // and small ones come hundreds at a time: one look for all of them, and
  // ten times as long nothing.
  const looking = new Map<string, boolean>();
  async function refresh(id: string) {
    if (looking.has(id)) {
      looking.set(id, true);
      return;
    }
    let took = 30;
    do {
      looking.set(id, false);
      await new Promise((done) => setTimeout(done, took * 10));
      const began = performance.now();
      await api.getTransfer(id).then((t) => held.renew(t)).catch(() => {});
      show();
      took = performance.now() - began;
    } while (looking.get(id));
    looking.delete(id);
  }

  function forget(id: string) {
    if (!speeds[id]) return;
    const { [id]: _, ...rest } = speeds;
    speeds = rest;
  }

  function sample(id: string, bytes: number) {
    const now = Date.now();
    const prev = speeds[id];
    if (!prev) {
      speeds = { ...speeds, [id]: { lastBytes: bytes, lastAtMs: now, bytesPerSec: 0 } };
      return;
    }
    const dt = (now - prev.lastAtMs) / 1000;
    if (dt < 0.4) return;
    const inst = Math.max(0, bytes - prev.lastBytes) / dt;
    const bps = prev.bytesPerSec === 0 ? inst : prev.bytesPerSec * 0.6 + inst * 0.4;
    speeds = { ...speeds, [id]: { lastBytes: bytes, lastAtMs: now, bytesPerSec: bps } };
  }

  function celebrate(id: string) {
    landed = new Set(landed).add(id);
    setTimeout(() => {
      const next = new Set(landed);
      next.delete(id);
      landed = next;
    }, 1600);
  }

  function onEvent(ev: BackendEvent) {
    switch (ev.type) {
      case 'offer_received':
        upsert(ev.transfer);
        // From someone new, maybe.
        void loadPeers();
        break;
      case 'transfer_updated':
        upsert(ev.transfer);
        break;
      case 'transfer_removed':
        held.remove(ev.id, ev.as_of);
        show();
        forget(ev.id);
        break;
      case 'groups_changed':
        void loadPeers();
        void loadGroups();
        break;
      case 'missed':
        void loadAll();
        break;
      case 'progress':
        held.progress(ev.id, ev.bytes_done, ev.bytes_total);
        show();
        sample(ev.id, ev.bytes_done);
        if (openId === ev.id) void refresh(ev.id);
        break;
      case 'hashing':
        held.hashing(ev.id, ev.hashing);
        show();
        break;
      case 'file_completed':
        if (openId === ev.id) void refresh(ev.id);
        break;
      case 'session_up':
        void loadStatus();
        // Someone new may have just been added (a code pairing on their side).
        if (!peers.some((p) => p.peer === ev.peer)) void loadPeers();
        break;
      case 'peer_updated':
        // What their transfers say of them comes by itself.
        void loadPeers();
        // Or they're blocked, and what they ask isn't shown.
        if (groups.length > 0) void loadGroups();
        break;
      case 'session_down':
        void loadStatus();
        break;
      case 'warning':
        notify('info', plain(ev.message));
        if (ev.peer) void loadPeers();
        break;
      case 'code_used':
        void loadPeers();
        break;
    }
  }

  function onConnection(state: ConnectionState) {
    if (state === 'back') {
      connection = null;
      // Anything may have changed while it was away.
      held.restart();
      void loadAll();
    } else {
      connection = state;
    }
  }

  // ---- loading ------------------------------------------------------------

  // What these find is from after the last time they were asked for, whatever
  // happened meanwhile.
  const loadStatus = again(async () => {
    status = await api.getStatus().catch(() => status);
    const { set = 0, connected = 0 } = status?.servers ?? {};
    alone = set > 0 && connected === 0 ? (alone ?? Date.now()) : null;
    // It takes a moment at the start.
    $cutOff = alone !== null && Date.now() - alone > 10_000;
  });
  /** Since when it has no connection to a server. */
  let alone: number | null = null;
  const CUT_OFF = "No connection to the FileShare server. People on other networks may be out of reach.";
  const loadPeers = again(async () => {
    [peers, who] = await Promise.all([api.listPeers().catch(() => peers), api.peopleList().catch(() => who)]);
  });
  const loadNearby = again(async () => {
    nearby = await api.listNearbyPeers().catch(() => nearby);
  });
  const loadGroups = again(async () => {
    groups = await api.groupsList().catch(() => groups);
  });
  $: online = new Set(status?.connected ?? []);

  const loadModules = again(async () => {
    clearTimeout(moduleTimer);
    [$modules, who] = await Promise.all([api.moduleList().catch(() => $modules), api.peopleList().catch(() => who)]);
    // Follow what one is busy with.
    const busy = (all: ModuleAction[]) => all.some((a) => a.busy);
    if ($modules.some(({ view: v, helper }) => helper?.busy || busy(v.actions) || v.people.some((p) => busy(p.actions)))) {
      moduleTimer = setTimeout(loadModules, 1000);
    }
  });

  async function loadAll() {
    const rest = [loadStatus(), loadPeers(), loadNearby(), loadModules(), loadGroups()];
    try {
      await loadTransfers();
    } catch (e) {
      // Unless the line at the top says it.
      if (!connection) notify('error', `FileShare is not running: ${String(e)}`);
    }
    await Promise.all(rest);
  }

  // ---- actions ------------------------------------------------------------

  async function pickAndSend(to: Person | null, folder = false) {
    try {
      const paths = await pickFilesOrFolders(folder);
      if (paths && paths.length > 0) toSend(paths, to);
    } catch (e) {
      notify('error', `Could not open the file picker: ${String(e)}`);
    }
  }

  async function send(to: Person, paths: string[], message: string | null, fromId?: string | null, picked?: string[] | null) {
    const going = {};
    if (sheet?.kind === 'send') sheet.going = going;
    try {
      if (to.module) {
        await api.sendFiles(to.module.to, paths, null, null, picked);
      } else if (to.group) {
        const told = newIn(to.group).map((p) => p.to);
        if (told.length > 0) await api.groupsSeen(to.group.to, told);
        const left = await api.sendFiles(to.group.to, paths, message, null, picked);
        if (left) notify('error', left);
      } else if (to.kind === 'nearby' && to.record) {
        await api.addPeer(to.record.peer, to.record.addresses, to.record.name);
        await api.sendFiles(to.record.peer, paths, message, fromId, picked);
        await loadPeers();
      } else if (to.peer) {
        await api.sendFiles(to.peer.peer ?? to.peer.handle ?? '', paths, message, fromId, picked);
      }
    } catch (e) {
      notify('error', `Could not send: ${String(e)}`);
      return;
    }
    // What was added meanwhile is still to be sent.
    const rest = (all: Unsent) => {
      const paths = all.paths.filter((p) => !sent.has(p));
      return paths.length > 0 ? { paths, to: all.to } : null;
    };
    const sent = new Set(paths);
    if (sheet?.kind === 'send' && sheet.going === going) {
      const left = rest(sheet);
      sheet = left && { kind: 'send', ...left };
    }
    if (unsent?.going === going) unsent = rest(unsent);
    await loadTransfers().catch(() => {});
  }

  async function sendDropped(to: Person, paths: string[]) {
    // The sheet says who that is.
    if (to.group && newIn(to.group).length > 0) return toSend(paths, to);
    const what = paths.length === 1 ? baseName(paths[0]) : `${paths.length} items`;
    notify('info', `Sending ${what} to ${to.name}`);
    await send(to, paths, null, null);
  }

  /** Offers being answered: a second press changes nothing. */
  const answering = new Set<string>();
  async function answer(id: string, how: () => Promise<unknown>, failed: string) {
    if (answering.has(id)) return;
    answering.add(id);
    try {
      await how();
      if (sheet?.kind === 'offer' && sheet.id === id) sheet = null;
    } catch (e) {
      notify('error', `${failed}: ${String(e)}`);
    } finally {
      answering.delete(id);
    }
    await loadTransfers().catch(() => {});
  }

  const accept = (t: TransferSummary, files: number[] | null = null, dest: string | null = null) =>
    answer(t.id, () => api.acceptTransfer(t.id, files, dest), 'Could not accept');
  const decline = (id: string) => answer(id, () => api.rejectTransfer(id), 'Could not decline');

  async function act(f: () => Promise<unknown>) {
    try {
      await f();
    } catch (e) {
      notify('error', String(e));
    }
  }

  /** What they offer is declined with that. */
  async function block(peer: string, name: string) {
    await act(async () => {
      await api.blockPeer(peer, true);
      sheet = null;
      notify('info', `Blocked ${name}. Unblock in Settings.`);
    });
    await Promise.all([loadPeers(), loadGroups()]);
  }

  const onSave = api.save && ((t: TransferSummary) => act(() => api.save!(t)));

  // An event says that it's gone.
  const removeTransfer = (id: string) => act(() => api.removeTransfer(id));

  /** Also those that aren't shown for being too many. */
  async function clearRecent() {
    // What couldn't be saved is only here.
    const all = over.flatMap((b) => b.all).filter((t) => !$unsaved.has(t.id));
    const gone = all.map((t) => api.removeTransfer(t.id));
    const failed = (await Promise.allSettled(gone)).find((r) => r.status === 'rejected');
    if (failed) notify('error', String(failed.reason));
  }

  /** A code that's on screen would no longer be good, and who was picked for a
   * new group is nowhere else. */
  const unfinished = () => sheet?.kind === 'add' || (sheet?.kind === 'group' && !sheet.to);

  /** Show an offer, or an invitation, still waiting for an answer (from its
   * notification). */
  async function openOffer(id: string) {
    await Promise.all([loadTransfers().catch(() => {}), loadGroups()]);
    // What's sent to a group has one notification.
    const offer = held.get(id) ?? held.all.find((t) => t.shared?.id === id);
    // Two of one's own identities may have been asked.
    const all = groups.filter((g) => `${g.to}/`.startsWith(`group://${id}/`));
    const to = (all.find((g) => g.asks) ?? all[0])?.to;
    if (!offer && !to) return;
    // The list has it.
    if (unfinished()) return;
    if (sheet?.kind === 'send') unsent = sheet;
    sheet = offer ? { kind: 'offer', id: offer.id } : { kind: 'group', to: to! };
  }

  async function handleLink(uri: string) {
    const offer = uri.match(/^fileshare:\/\/offer\/([^?#]+)/)?.[1];
    if (offer) return openOffer(offer);
    notify('info', 'Adding who that code is from…');
    try {
      const { peer } = await api.openLink(uri);
      await loadPeers();
      const name = peers.find((p) => p.peer === peer)?.name;
      notify('success', name ? `${name} was added.` : 'Contact added.');
    } catch (e) {
      notify('error', `Couldn't add who that code is from: ${String(e)}`);
    }
  }

  async function openLinks() {
    for (const uri of await api.takePendingDeepLinks().catch(() => [])) void handleLink(uri);
  }

  function personAt(pos: { x: number; y: number }): string | null {
    return document.elementFromPoint(pos.x, pos.y)?.closest<HTMLElement>('[data-drop]')?.dataset.drop ?? null;
  }

  /** Of what was dropped or shared. */
  function leftOut(files: number) {
    if (files > 0) notify('error', `Couldn't read ${files === 1 ? 'a file' : `${files} files`}, so ${files === 1 ? "it's" : "they're"} left out.`);
  }

  /** Open the send sheet for files shared from another app or the OS. */
  async function openShared() {
    const batches = await api.takePendingShare().catch(() => []);
    leftOut(batches.reduce((n, b) => n + (b.failed ?? 0), 0));
    const paths = batches.flatMap((b) => b.paths);
    if (paths.length === 0) return;
    const key = [...batches].reverse().find((b) => b.to)?.to ?? null;
    const to = key ? everyone.find(isKeyed(key)) : null;
    // The way that was picked there, if it's one of several.
    const way = to?.key === key ? null : to?.ways?.find((w) => w.key === key || w.way === key);
    toSend(paths, to && way ? through(to, way) : (to ?? null));
  }

  /** Choose who gets these too, beside those that nobody was chosen for yet. */
  function toSend(paths: string[], to: Person | null) {
    const before = sheet?.kind === 'send' ? sheet : unsent;
    const all = { ...before, paths: [...new Set([...(before?.paths ?? []), ...paths])], to: to ?? before?.to ?? null };
    // First the setup, the incoming offer, or whom to add or to make a group of.
    if (onboarding || away || sheet?.kind === 'offer' || unfinished()) unsent = all;
    else sheet = { ...all, kind: 'send' };
  }

  /** What to send, once nothing else is open. */
  let unsent: Unsent | null = null;
  $: if (sheet === null && !onboarding && !away && unsent) {
    sheet = { ...unsent, kind: 'send' };
    unsent = null;
  }

  let step = 0;
  const back = backCloses(() => {
    if (setup) step -= 1;
    else sheet = null;
  });
  $: back.open(setup ? step > 0 : sheet !== null);
  // Beside the people, or above them.
  const besides = window.matchMedia('(min-width: 900px)');
  let wide = besides.matches;
  const measure = () => (wide = besides.matches);
  besides.addEventListener('change', measure);

  onMount(async () => {
    // First: a browser may have it in another tab. And what happens while the
    // rest is loaded counts as well.
    unsubs.push(await listenConnection(onConnection));
    unsubs.push(await listenBackendEvents(onEvent));
    await loadAll();
    try {
      onboarding = !!status && shouldOnboard(localStorage, { contacts: people.length, transfers: held.all.length });
    } catch {
      onboarding = false;
    }

    unsubs.push(await listenDeepLinks(openLinks));
    unsubs.push(await listenShared(openShared));
    // What came before anyone listened.
    void openLinks();
    void openShared();
    unsubs.push(await listenTraySend(() => void pickAndSend(null)));
    unsubs.push(await listenOpenOffer((id) => void openOffer(id)));
    // Only whom the window said it goes to. If something moved after all, ask.
    const aim = (at: { x: number; y: number }) => {
      const key = personAt(at);
      const to = key === dragOver ? shown.everyone.find((x) => x.key === key) : null;
      dragging = false;
      dragOver = null;
      return to ?? null;
    };
    let aimed: Person | null | undefined;
    unsubs.push(
      await listenDragDrop((p) => {
        if (p.type === 'leave') {
          dragging = false;
          dragOver = null;
        } else if (p.type === 'reading') {
          aimed = aim(p.position);
        } else if (p.type === 'drop') {
          const to = aimed === undefined ? aim(p.position) : aimed;
          aimed = undefined;
          if (p.error) notify('error', p.error);
          leftOut(p.failed ?? 0);
          if (p.paths.length === 0) return;
          // On a person: send right away. Anywhere else: choose who.
          if (to) void sendDropped(to, p.paths);
          else toSend(p.paths, null);
        } else {
          dragging = true;
          dragOver = personAt(p.position);
        }
      })
    );

    // Every 2 s: who is nearby, and the modules while their settings show.
    // Every 8 s: the modules otherwise, and whether a server is there.
    let ticks = 0;
    timer = setInterval(async () => {
      ticks += 1;
      speeds = slowed(speeds, Date.now());
      await loadNearby();
      if (ticks % 4 === 0) void loadStatus();
      if (sheet?.kind === 'settings' || ticks % 4 === 0) await loadModules();
    }, 2000);
  });

  onDestroy(() => {
    clearTimeout(moduleTimer);
    back.stop();
    besides.removeEventListener('change', measure);
    unsubs.forEach((u) => u());
    if (timer) clearInterval(timer);
  });
</script>

{#snippet tiles(all: Person[])}
  <div class="tiles">
    {#each all as p (p.key)}
      <div class="tile" class:over={dragOver === p.key} data-drop={p.key}>
        <button type="button" class="tile-tap" title={dragging ? null : `Send to ${p.name}`} onclick={() => pickAndSend(p)}>
          <Avatar name={p.name} seed={p.key} size={64} online={p.online} />
          <span class="cell-main">
            <span class="cell-title">{p.name}</span>
            <span class="cell-sub">{about(p)}</span>
          </span>
        </button>
        {#if hasMore(p)}
          <button
            type="button"
            class="icon-btn tile-more"
            aria-label="About {p.name}"
            onclick={() => showAbout(p)}
          >
            <Icon name="more" size={18} />
          </button>
        {/if}
      </div>
    {/each}
  </div>
{/snippet}

{#snippet row(t: TransferSummary)}
    <TransferRow
      {t}
      speed={speeds[t.id]?.bytesPerSec ?? 0}
    celebrate={landed.has(t.id)}
      onOpen={(x) => (sheet = { kind: 'offer', id: x.id })}
      onAccept={(x) => accept(x)}
      onDecline={(x) => decline(x.id)}
      onPause={(id) => act(() => api.pauseTransfer(id))}
      onResume={(id) => act(() => api.resumeTransfer(id))}
      onCancel={(id) => act(() => api.cancelTransfer(id))}
      onRetry={(id) => act(() => api.retryTransfer(id))}
      onRemove={removeTransfer}
      {onSave}
    />
{/snippet}

{#snippet rows(all: Bundle[])}
  {#each all as { key, all: those } (key)}
    {#if those.length > 1}
      <TogetherRow
        all={those}
        speed={those.reduce((sum, t) => sum + (speeds[t.id]?.bytesPerSec ?? 0), 0)}
        {row}
        onCancel={(id) => act(() => api.cancelTransfer(id))}
        onRemove={removeTransfer}
      />
    {:else}
      {@render row(those[0])}
    {/if}
  {/each}
{/snippet}

{#snippet happening()}
  {#each invites as g (g.to)}
    <InviteRow
      group={g}
      onOpen={() => (sheet = { kind: 'group', to: g.to })}
      onAnswer={async (yes) => {
        await act(() => api.groupsAnswer(g.to, yes));
        await loadGroups();
      }}
    />
  {/each}
  {@render rows(live)}
{/snippet}

<p class="unseen" role="status">{said}</p>
<div class="app" class:dragging inert={covered}>
  <header class="top" data-tauri-drag-region inert={away}>
    <svg class="mark" viewBox="0 0 32 32" aria-hidden="true">
      <rect x="3" y="3" width="17" height="21" rx="5" fill="var(--pop)" transform="rotate(-8 11 13)" />
      <rect x="10" y="7" width="18" height="22" rx="5" fill="var(--stage)" />
      <path d="M19 23v-9.5M15 17l4-4 4 4" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" />
    </svg>
    <h1 data-tauri-drag-region>FileShare</h1>
    <button type="button" class="icon-btn" aria-label="Activity" title="Network and disk activity" onclick={() => (sheet = { kind: 'activity' })}>
      <Icon name="activity" size={21} />
    </button>
    <button type="button" class="icon-btn" aria-label="Settings" onclick={() => (sheet = { kind: 'settings' })}>
      <Icon name="gear" size={21} />
    </button>
    {#if everyone.length > 0}
      <button type="button" class="btn add" aria-label="Add someone" onclick={() => (sheet = { kind: 'add' })}>
        <Icon name="plus" size={18} /> <span>Add someone</span>
      </button>
    {/if}
  </header>

  {#if connection}
    <div class="conn">
      <span>{trouble}</span>
      {#if connection === 'elsewhere'}
        <button type="button" class="btn" onclick={() => void api.restartApp()}>Use it here</button>
      {:else if typeof connection === 'object'}
        <button type="button" class="btn" onclick={() => void api.restartApp()}>Reload</button>
      {:else if connection === 'unavailable'}
        <button type="button" class="btn" onclick={() => void api.restartApp()}>Restart FileShare</button>
      {/if}
    </div>
  {:else if $cutOff}
    <div class="conn soft"><span>{CUT_OFF}</span></div>
  {/if}

  <main inert={away} use:steady>
    <div class="content">
      {#if busy && !wide}
        <div class="transfers">
          {@render happening()}
        </div>
      {/if}
      <div class="stage-wrap" class:always={shown.everyone.length === 0}>
        <Stage
          people={shown.everyone}
          {dragging}
          over={dragOver}
          {canPickFolder}
          {about}
          {hasMore}
          sections={shown.sections}
          onModulesChanged={loadModules}
          onNotify={notify}
          onSend={pickAndSend}
          onAbout={showAbout}
          onAdd={() => (sheet = { kind: 'add' })}
        />
      </div>
      <section class="col-people" class:covered={shown.everyone.length === 0}>
        {#if shown.people.length > 0}
          <h3 class="group-title first">People</h3>
          {@render tiles(shown.people)}
        {/if}
        {#if shown.groupPeople.length > 0}
          <h3 class="group-title">Groups</h3>
          {@render tiles(shown.groupPeople)}
        {/if}
        {#if shown.nearbyPeople.length > 0}
          <h3 class="group-title">Nearby</h3>
          {@render tiles(shown.nearbyPeople)}
        {/if}

        {#each shown.sections as s (s.id)}
          <h3 class="group-title">{s.name}</h3>
          {#if s.people.length > 0}{@render tiles(s.people)}{/if}
          {#if s.actions.length + s.notes.length > 0}
            <div class="group module">
              {#each s.notes as line}<p class="muted">{line}</p>{/each}
              <ModuleActions module={s.id} actions={s.actions} onChanged={loadModules} onNotify={notify} />
            </div>
          {/if}
        {/each}
      </section>

      <section class="col-activity">
        {#if busy && wide}
          <h3 class="group-title first">Happening now</h3>
          <div class="transfers">
            {@render happening()}
          </div>
        {/if}
        {#if recent.length > 0}
          <div class="recent-head">
            <h3 class="group-title" class:first={!busy}>Recent</h3>
            <button type="button" class="btn plain" onclick={clearRecent}>Clear</button>
          </div>
          <div class="transfers">
            {@render rows(recent)}
          </div>
          {#if over.length > most}
            <button type="button" class="btn plain" onclick={() => (most *= 4)}>Show more ({(over.length - most).toLocaleString()})</button>
          {/if}
        {:else if !busy && wide}
          <h3 class="group-title first">Transfers</h3>
          <p class="hint muted">
            <Icon name="inbox" size={26} /> Nothing moving yet. Files you send and receive show up here.
          </p>
        {/if}
      </section>
    </div>
  </main>

  {#if everyone.length > 0}
    <div class="send-bar" inert={away}>
      <button type="button" class="btn primary" onclick={() => pickAndSend(null)}>
        <Icon name="send" size={18} /> Send files
      </button>
      {#if canPickFolder}
        <button type="button" class="btn folder" aria-label="Send a folder" title="Send a folder" onclick={() => pickAndSend(null, true)}>
          <Icon name="folder" size={18} />
        </button>
      {/if}
    </div>
  {/if}
</div>

{#if sheet?.kind === 'send'}
  <SendSheet
    bind:paths={sheet.paths}
    bind:recipient={sheet.to}
    bind:message={sheet.message}
    people={everyone}
    {about}
    onAdd={() => {
      if (sheet?.kind === 'send') unsent = sheet;
      sheet = { kind: 'add' };
    }}
    onSend={send}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'add'}
  <AddSheet
    {nearby}
    contacts={[...added]}
    self={status?.peer_id ?? null}
    onAdded={loadPeers}
    start={sheet.start ?? 'menu'}
    onGroup={people.length > 0 ? () => (sheet = { kind: 'group', to: null }) : null}
    onNotify={notify}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'group' && (groupOpen || !sheet.to)}
  {#key sheet.to}
    <GroupSheet
      group={groupOpen}
      {people}
      onChanged={loadGroups}
      onMade={(to) => {
        sheet = { kind: 'group', to };
        // It isn't known if they couldn't be asked for.
        closeGone(transfers, groups);
      }}
      onSend={(p) => {
        sheet = null;
        void pickAndSend(p);
      }}
      onBlock={block}
      onNotify={notify}
      onClose={() => (sheet = null)}
    />
  {/key}
{:else if sheet?.kind === 'settings'}
  <SettingsSheet
    {status}
    onModulesChanged={loadModules}
    onStatusChanged={async () => {
      await Promise.all([loadStatus(), loadPeers()]);
    }}
    onOpenRelays={() => (sheet = { kind: 'relays' })}
    onRunSetup={() => {
      sheet = null;
      onboarding = true;
    }}
    onNotify={notify}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'relays'}
  <RelaysSheet onNotify={notify} onClose={() => (sheet = null)} />
{:else if sheet?.kind === 'activity'}
  <ActivitySheet onClose={() => (sheet = null)} />
{:else if sheet?.kind === 'contact'}
  <PersonSheet
    person={sheet.person}
    {people}
    onChanged={async () => {
      await loadPeers();
      await loadModules();
    }}
    onSend={(p) => {
      sheet = null;
      void pickAndSend(p);
    }}
    onNotify={notify}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'offer' && offerOpen}
  <!-- What's chosen in it is of this one. -->
  {#key offerOpen.id}
    <OfferSheet
      offer={offerOpen}
      speed={speeds[offerOpen.id]?.bytesPerSec ?? 0}
      defaultDownloadDir={status?.download_dir ?? ''}
      onAccept={(id, files, dest) => accept(offerOpen!, files, dest)}
      onReject={decline}
      onVerifyPeer={async (peer) => {
        await act(() => api.updatePeer({ peer, verified: true }));
        await loadPeers();
      }}
      onBlock={block}
      onClose={() => (sheet = null)}
    />
  {/key}
{/if}

{#if dragging && shown.everyone.length > 0}
  <DropTray
    over={dragOver ? (shown.everyone.find((x) => x.key === dragOver)?.name ?? null) : null}
  />
{/if}

{#if setup}
  <Onboarding
    bind:index={step}
    {status}
    onStatusChanged={async () => {
      await loadStatus();
    }}
    onNotify={notify}
    onFinish={finishOnboarding}
  />
{/if}

<ToastStack {toasts} onDismiss={(id) => (toasts = toasts.filter((t) => t.id !== id))} />

<style>
  .app {
    height: 100%;
    display: flex;
    flex-direction: column;
    padding-left: var(--safe-left);
    padding-right: var(--safe-right);
  }

  .top {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: calc(var(--safe-top) + var(--titlebar) + 12px) 24px 10px;
  }

  .top h1 {
    flex: 1;
    font-size: 25px;
    font-weight: 750;
    letter-spacing: -0.015em;
  }

  .mark {
    width: 34px;
    height: 34px;
    margin-right: 3px;
    pointer-events: none;
  }

  .top .add {
    margin: 0 2px 0 6px;
    background: var(--accent-soft);
    color: var(--accent);
  }

  .top .icon-btn {
    width: 40px;
    height: 40px;
    color: var(--text-2);
  }

  main {
    flex: 1;
    overflow-y: auto;
    -webkit-overflow-scrolling: touch;
  }

  .content {
    max-width: 640px;
    margin: 0 auto;
    padding: 4px 16px calc(96px + var(--safe-bottom));
  }

  .transfers {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 10px;
    margin-bottom: 16px;
  }

  /* Files are in the air: everyone who can take them says so. */
  .dragging .tile:not(.over) {
    box-shadow: inset 0 0 0 2px color-mix(in srgb, var(--accent) 45%, transparent);
  }

  .stage-wrap {
    display: none;
  }

  .stage-wrap.always {
    display: block;
    margin: 8px 0 16px;
  }

  .col-people.covered {
    display: none;
  }

  .group-title.first {
    margin-top: 20px;
  }

  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(104px, 1fr));
    gap: 10px;
  }

  .tile {
    position: relative;
    border-radius: 22px;
    background: var(--surface);
    box-shadow: var(--shadow);
    transition: transform 0.35s var(--spring), background 0.15s;
  }

  .tile:hover {
    transform: translateY(-3px);
  }

  .tile:active {
    transform: scale(0.97);
  }

  .tile-tap {
    display: flex;
    flex-direction: column;
    align-items: center;
    width: 100%;
    height: 100%;
    padding: 18px 8px 14px;
    border: none;
    border-radius: inherit;
    background: transparent;
    text-align: center;
  }

  .tile-tap .cell-main {
    flex: none;
    width: 100%;
    margin-top: 11px;
  }

  /* Device names are long, and the end is what tells them apart. */
  .tile-tap .cell-title {
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    white-space: normal;
    overflow-wrap: anywhere;
    text-wrap: balance;
    font-weight: 600;
    line-height: 1.25;
  }

  .tile-more {
    position: absolute;
    top: 4px;
    right: 4px;
    width: 32px;
    height: 32px;
    color: var(--text-3);
  }

  .tile.over {
    background: color-mix(in srgb, var(--accent) 14%, var(--surface));
    box-shadow: inset 0 0 0 3px var(--accent);
  }

  .tile.over {
    transform: scale(1.06);
  }

  .recent-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
  }

  .tiles + .module {
    margin-top: 10px;
  }

  .module p {
    margin: 12px 16px;
    font-size: 14px;
  }

  /** Only for screen readers. */
  .unseen {
    position: absolute;
    width: 1px;
    height: 1px;
    margin: 0;
    overflow: hidden;
    clip-path: inset(50%);
  }

  .hint {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 26px 22px;
    border: 2px dashed var(--line);
    border-radius: var(--radius);
    font-size: 14px;
  }

  .send-bar {
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    display: flex;
    justify-content: center;
    padding: 12px 16px calc(12px + var(--safe-bottom));
    pointer-events: none;
    background: linear-gradient(to top, var(--bg) 55%, transparent);
  }

  .send-bar {
    gap: 8px;
  }

  .send-bar .btn {
    pointer-events: auto;
    min-height: 50px;
    min-width: 200px;
    font-size: 16px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.18);
  }

  .send-bar .btn.folder {
    min-width: 50px;
    padding: 0 14px;
    background: var(--surface);
    color: var(--accent);
  }

  .conn {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    margin: 0 16px 8px;
    padding: 10px 14px;
    border-radius: 12px;
    background: var(--danger-soft);
    font-size: 14px;
  }

  .conn.soft {
    background: var(--accent-soft);
  }

  .conn span {
    flex: 1;
    min-width: 200px;
  }

  @media (max-width: 480px) {
    .top {
      padding-left: 16px;
      padding-right: 10px;
    }

    .top .add {
      padding: 0 11px;
    }

    .top .add span {
      display: none;
    }
  }

  /* Wide windows and landscape tablets: people left, transfers right. */
  @media (min-width: 900px) {
    .content {
      max-width: 1128px;
      padding: 0 24px calc(20px + var(--safe-bottom));
      display: grid;
      grid-template-columns: minmax(0, 1.12fr) minmax(0, 1fr);
      gap: 24px;
      align-items: start;
    }

    /* Everyone is on the stage here, and it stays while transfers scroll. */
    .stage-wrap,
    .stage-wrap.always {
      display: block;
      position: sticky;
      top: 4px;
      margin: 4px 0 0;
      --stage-height: clamp(430px, calc(100vh - var(--titlebar) - 92px), 720px);
    }

    .col-people {
      display: none;
    }

    .group-title.first {
      margin-top: 8px;
    }

    .send-bar {
      display: none;
    }
  }

  /* Phones on their side: little height, so keep the header and button small. */
  @media (max-height: 500px) {
    .top {
      padding-top: 6px;
    }

    .top h1 {
      font-size: 20px;
    }

    .send-bar {
      justify-content: flex-end;
      background: none;
      padding: 8px calc(16px + var(--safe-right)) calc(8px + var(--safe-bottom));
    }

    .send-bar .btn {
      min-height: 44px;
      min-width: 0;
    }

    .content {
      padding-bottom: calc(72px + var(--safe-bottom));
    }
  }
</style>
