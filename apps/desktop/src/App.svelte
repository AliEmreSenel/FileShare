<script lang="ts">
  import { onDestroy, onMount, tick } from 'svelte';
  import { apart, describeFiles, files, plain } from './lib/format';
  import Avatar from './components/Avatar.svelte';
  import Sheet from './components/Sheet.svelte';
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
  import { allSteps, ONBOARDED, ONBOARDED_KEY, onboardingSteps, type Step } from './lib/onboarding';
  import ModuleActions from './components/ModuleActions.svelte';
  import { again, slowed, Transfers } from './lib/live';
  import { backCloses, steady } from './lib/page';
  import { cutOff, isForeign, linkedBy, modules, peerLabel, unnamed, unsaved } from './lib/via';
  import { asPerson, bundles, everyoneIn, newIn, isLive, nameIn, summed, type Bundle } from './lib/groups';
  import { hasSeveral, isKeyed, named, networks, people as known, through, together } from './lib/people';
  import {
    api,
    baseName,
    canPickFolder,
    isMobile,
    isWeb,
    listenBackendEvents,
    listenConnection,
    listenDeepLinks,
    listenShared,
    listenDragDrop,
    listenTraySend,
    listenOpenOffer,
    mayNotify,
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
    Ranges,
    SpeedSample,
    ToastItem,
    TransferSummary,
    Version,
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
    /** What to do with what's here of it already. */
    | { kind: 'cancel'; id: string }
    | null = null;

  /** The pages of the setup that are shown now. */
  let onboarding: Step[] = [];
  /** What's wrong is more important. */
  $: setup = onboarding.length > 0 && !connection;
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

  const setupFor = async () => ({
    web: isWeb,
    mobile: isMobile,
    notifications: (await mayNotify().catch(() => 'no')) === 'ask',
  });

  function finishOnboarding(add: 'mycode' | 'enter' | 'nearby' | null) {
    try {
      localStorage.setItem(ONBOARDED_KEY, ONBOARDED);
    } catch {
      // Private browsing: it shows again next time, nothing worse.
    }
    onboarding = [];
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
  $: people = buildPeople(peers, nearby, fromModules, online, who, status?.versions);
  $: $known = people;

  function buildPeople(
    peers: PeerEntry[],
    nearby: PeerRecord[],
    fromModules: Person[],
    online: Set<string>,
    who: Known[],
    versions: Record<string, Version> = {}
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
        version: versions[p.peer ?? ''],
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
    if (p.ways) return hasSeveral(p) ? networks(p) : `${p.ways.length} devices`;
    if (p.module) {
      const via = p.module.peers.length > 0 ? `FileShare over ${p.module.of.name}` : p.module.of.name;
      const detail = p.module.detail;
      return p.module.contact ? [detail, via].filter(Boolean).join(' · ') : detail;
    }
    if (p.kind === 'nearby') return 'Not a contact yet';
    if (p.version) return p.version === 'older' ? 'Older version' : 'Newer version';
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

  const asks = (b: Bundle) => b.all.some((t) => t.status.state === 'awaiting_decision');
  const rank = (b: Bundle) => (asks(b) ? 0 : b.all.some(isLive) ? 1 : 2);
  /** What's to be answered, what's going, and then what's over: the newest first. */
  $: all = bundles(transfers).sort((a, b) => rank(a) - rank(b) || b.all[0].created_at - a.all[0].created_at);
  $: asked = all.filter(asks);
  $: others = all.slice(asked.length);
  $: over = others.filter((b) => !b.all.some(isLive));
  /** A few are always there to see. All others are one line, that can be opened. */
  $: few = wide ? 8 : 3;
  $: rest = others.length > few + 1 ? others.slice(few) : [];
  $: inRest = rest.flatMap((b) => b.all);
  const MOST = 50;
  let most = MOST;
  let restOpen = false;
  const speedOf = (all: TransferSummary[], speeds: Record<string, SpeedSample>) =>
    all.reduce((sum, t) => sum + (speeds[t.id]?.bytesPerSec ?? 0), 0);
  $: total = summed(inRest, speedOf(inRest, speeds));
  $: any = all.length + invites.length > 0;
  /** For who can't see the row that appears, or the line at the top. */
  $: tell([
    ...(trouble ? [{ id: trouble, what: () => trouble! }] : []),
    ...($cutOff ? [{ id: CUT_OFF, what: () => CUT_OFF }] : []),
    ...transfers
      .filter((t) => t.status.state === 'awaiting_decision')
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
  // Whom a module no longer has can't be shown.
  $: if (sheet?.kind === 'contact') {
    const { key } = sheet.person;
    const now = everyone.find(isKeyed(key));
    if (!now) sheet = null;
    else if (now !== sheet.person) sheet = { kind: 'contact', person: now };
  }
  $: groupOpen = sheet?.kind === 'group' ? (groups.find((g) => g.to === (sheet as { to: string | null }).to) ?? null) : null;
  $: offerOpen = sheet?.kind === 'offer' || sheet?.kind === 'cancel' ? transfers.find((t) => t.id === (sheet as { id: string }).id) : undefined;
  $: closeGone(transfers, groups);
  /** It was withdrawn, or taken off the list elsewhere, or is over. Or the group
   * ended. */
  function closeGone(all: TransferSummary[], groups: Group[]) {
    const open = sheet?.kind === 'offer' || sheet?.kind === 'cancel' ? sheet : null;
    const its = open && all.find((t) => t.id === open.id);
    if (open && (!its || (open.kind === 'cancel' && !isLive(its)))) sheet = null;
    if (sheet?.kind === 'group' && sheet.to && !groups.some((g) => g.to === (sheet as { to: string }).to)) sheet = null;
  }

  function upsert(t: TransferSummary) {
    const before = held.get(t.id)?.status.state;
    if (!held.put(t)) return;
    show();
    if (before === 'active' && t.status.state === 'completed') celebrate(t.id);
    if (t.status.state === 'active') sample(t.id, t.bytes_done);
    else forget(t.id);
  }

  async function loadTransfers() {
    await held.load();
    listed = held.all;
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

  async function send(to: Person, paths: string[], message: string | null, picked?: string[] | null) {
    const going = {};
    if (sheet?.kind === 'send') sheet.going = going;
    try {
      if (to.module) {
        await api.sendFiles(to.module.to, paths, null, picked);
      } else if (to.group) {
        const told = newIn(to.group).map((p) => p.to);
        if (told.length > 0) await api.groupsSeen(to.group.to, told);
        const left = await api.sendFiles(to.group.to, paths, message, picked);
        if (left) notify('error', left);
      } else if (to.kind === 'nearby' && to.record) {
        await api.addPeer(to.record.peer, to.record.addresses, to.record.name);
        await api.sendFiles(to.record.peer, paths, message, picked);
        await loadPeers();
      } else if (to.peer) {
        await api.sendFiles(to.peer.peer ?? to.peer.handle ?? '', paths, message, picked);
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

  const accept = (t: TransferSummary, files: Ranges | null = null, dest: string | null = null) =>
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
      await api.peopleBlock(peer, true);
      sheet = null;
      notify('info', `Blocked ${name}. Unblock in Settings.`);
    });
    await Promise.all([loadPeers(), loadGroups()]);
  }

  const onSave = api.save && ((t: TransferSummary) => act(() => api.save!(t)));

  /** What's here of it already may be of use. */
  const cancel = (t: TransferSummary) => {
    if (t.role === 'Receiver' && t.counts.done > 0 && !isForeign(t)) sheet = { kind: 'cancel', id: t.id };
    else void act(() => api.cancelTransfer(t.id));
  };
  async function cancelAnd(id: string, remove: boolean) {
    sheet = null;
    await act(() => api.cancelTransfer(id, remove));
  }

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
    const to = groups.find((g) => g.to === `group://${id}`)?.to;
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
      const peer = await api.addBy(uri);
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
    if (onboarding.length > 0 || away || sheet?.kind === 'offer' || unfinished()) unsent = all;
    else sheet = { ...all, kind: 'send' };
  }

  /** What to send, once nothing else is open. */
  let unsent: Unsent | null = null;
  $: if (sheet === null && onboarding.length === 0 && !away && unsent) {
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
      const used = { contacts: people.length, transfers: held.all.length };
      if (status) onboarding = onboardingSteps(localStorage, used, await setupFor());
    } catch {
      // Without a place to note that it was shown it would be every time.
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
      onCancel={cancel}
      onSendAgain={(id) => act(() => api.sendAgain(id))}
      onRemove={removeTransfer}
      {onSave}
    />
{/snippet}

{#snippet rows(all: Bundle[])}
  {#each all as { key, all: those } (key)}
    {#if those.length > 1}
      <TogetherRow
        all={those}
        speed={speedOf(those, speeds)}
        {row}
        onCancel={cancel}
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
  {@render rows(asked)}
  {@render rows(rest.length > 0 ? others.slice(0, few) : others)}
  {#if rest.length > 0}
    <button type="button" class="rest" aria-expanded={restOpen} onclick={() => ((restOpen = !restOpen), (most = MOST))}>
      <span class="cell-main">
        <span class="cell-title">{rest.length.toLocaleString()} more transfers</span>
        <span class="cell-sub">{total.line}</span>
        {#if total.pct !== null}<span class="bar"><span style="width:{total.pct}%"></span></span>{/if}
      </span>
      <span class="turn" class:open={restOpen}><Icon name="chevron" size={18} /></span>
    </button>
    {#if restOpen}
      {@render rows(rest.slice(0, most))}
      {#if rest.length > most}
        <button type="button" class="btn plain" onclick={() => (most *= 4)}>Show more ({(rest.length - most).toLocaleString()})</button>
      {/if}
    {/if}
  {/if}
  {#if over.length > 0 && (wide || restOpen)}
    <button type="button" class="btn plain clear" onclick={clearRecent}>Clear finished</button>
  {/if}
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
      {#if any && !wide}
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
        {#if wide}
          <h3 class="group-title first">Transfers</h3>
          {#if any}
            <div class="transfers">
              {@render happening()}
            </div>
          {:else}
            <p class="hint muted">
              <Icon name="inbox" size={26} /> Nothing moving yet. Files you send and receive show up here.
            </p>
          {/if}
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
    onGroup={people.length > 0 && $modules.some((m) => m.id === 'groups' && m.on) ? () => (sheet = { kind: 'group', to: null }) : null}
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
      void setupFor().then((env) => (onboarding = allSteps(env)));
    }}
    onNotify={notify}
    onClose={() => (sheet = null)}
  />
{:else if sheet?.kind === 'relays'}
  <RelaysSheet onNotify={notify} onBack={() => (sheet = { kind: 'settings' })} onClose={() => (sheet = null)} />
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
{:else if sheet?.kind === 'cancel' && offerOpen}
  {@const { id, counts } = offerOpen}
  <Sheet title="Cancel this transfer?" onClose={() => (sheet = null)}>
    <div class="question">
      <p>{counts.done.toLocaleString()} of {files(counts.files)} from {peerLabel(offerOpen, $modules)} {counts.done === 1 ? 'is' : 'are'} here already.</p>
      <button type="button" class="btn block" onclick={() => cancelAnd(id, false)}>Cancel, and keep what's here</button>
      <button type="button" class="btn danger block" onclick={() => cancelAnd(id, true)}>Cancel, and delete what's here</button>
    </div>
  </Sheet>
{/if}

{#if dragging && shown.everyone.length > 0}
  <DropTray
    over={dragOver ? (shown.everyone.find((x) => x.key === dragOver)?.name ?? null) : null}
  />
{/if}

{#if setup}
  <Onboarding
    steps={onboarding}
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

  .rest {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 18px;
    border: none;
    border-radius: var(--radius);
    background: var(--surface);
    box-shadow: var(--shadow);
    text-align: left;
  }

  .rest .bar {
    display: block;
    height: 5px;
    margin-top: 7px;
    border-radius: 999px;
    background: var(--surface-2);
    overflow: hidden;
  }

  .rest .bar span {
    display: block;
    height: 100%;
    background: var(--accent);
    transition: width 0.3s linear;
  }

  .turn {
    display: inline-grid;
    color: var(--text-3);
    transition: transform 0.2s var(--ease);
  }

  .turn.open {
    transform: rotate(90deg);
  }

  .clear {
    justify-self: end;
  }

  .question {
    display: grid;
    gap: 12px;
  }

  .question p {
    margin: 0 0 6px;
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
