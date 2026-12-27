// What the app asks FileShare for. The program behind it is the same
// everywhere; how it's reached, and what the system can do, is in `host`.
import { host } from '$host';
import { plain } from './format';
import { parseScanned, type Scanned } from './qr';
import type {
  ActivitySnapshot,
  AppConfig,
  Module,
  ModuleOffer,
  ModuleWords,
  CodeWithQr,
  Group,
  GuiStatus,
  IdentitiesListResponse,
  FilePriority,
  IdentityInfo,
  Known,
  PeerEntry,
  RateLimits,
  PeerRecord,
  QrPayload,
  RelayInfo,
  RelayListResponse,
  RelayPassInfo,
  RelayStatusResponse,
  TransferMap,
  TransferSummary,
} from './types';

const call = <T>(command: string, args?: Record<string, unknown>) =>
  host.call<T>(command, args).catch((e) => {
    throw plain(String(e));
  });
const callExt = <T = unknown>(method: string, params: Record<string, unknown> = {}) =>
  call<T>('call_ext', { method, params });

export const api = {
  getStatus: () => call<GuiStatus>('get_status'),
  listTransfers: () => call<TransferSummary[]>('list_transfers'),
  getTransfer: (id: string) => call<TransferSummary>('get_transfer', { id }),
  transferMap: (id: string) => call<TransferMap>('transfer_map', { id }),
  /** `modules` are those that may change what's sent; `null` for the ones that always do.
   * Returns who of a group isn't sent it, and why. */
  sendFiles: (to: string, paths: string[], message?: string | null, fromIdentity?: string | null, modules?: string[] | null) =>
    call<string | null>('send_files', {
      to,
      paths,
      message: message ?? null,
      fromIdentity: fromIdentity ?? null,
      modules: modules ?? null,
    }),
  acceptTransfer: (id: string, files: number[] | null, destDir: string | null) =>
    call<void>('accept_transfer', { id, files, destDir }),
  rejectTransfer: (id: string, reason?: string | null) =>
    call<void>('reject_transfer', { id, reason: reason ?? null }),
  pauseTransfer: (id: string) => call<void>('pause_transfer', { id }),
  resumeTransfer: (id: string) => call<void>('resume_transfer', { id }),
  retryTransfer: (id: string) => call<void>('retry_transfer', { id }),
  /** This transfer's own speed limit in bytes/s; null lifts it. */
  setTransferLimit: (id: string, limit: number | null) => call<void>('set_transfer_limit', { id, limit }),
  setFilePriority: (id: string, files: number[], priority: FilePriority) =>
    call<void>('set_file_priority', { id, files, priority }),
  /** Let a transfer use mobile data / a metered network. */
  allowMetered: (id: string, allow: boolean) => call<void>('allow_metered', { id, allow }),
  getActivity: (seconds: number) => call<ActivitySnapshot>('get_activity', { seconds }),
  cancelTransfer: (id: string, reason?: string | null) =>
    call<void>('cancel_transfer', { id, reason: reason ?? null }),
  removeTransfer: (id: string) => call<void>('remove_transfer', { id }),
  listPeers: () => call<PeerEntry[]>('list_peers'),
  listNearbyPeers: () => call<PeerRecord[]>('list_nearby_peers'),
  updatePeer: (input: {
    peer: string;
    name?: string | null;
    verified?: boolean | null;
    auto_accept?: boolean | null;
    dest_dir?: string | null;
    preferred_identity?: string | null;
    limits?: RateLimits | null;
  }) => call<void>('update_peer', { input }),
  addPeer: (peer: string, addresses: string[], name?: string | null) =>
    call<void>('add_peer', { peer, addresses, name: name ?? null }),
  removePeer: (peer: string) => call<void>('remove_peer', { peer }),
  blockPeer: (peer: string, blocked: boolean) => call<void>('block_peer', { peer, blocked }),
  /** Withdraw a pairing code nobody used. */
  revokeCode: (code: string) => call<void>('revoke_code', { code }),
  /** Open a received file with its usual app. */
  openPath: host.openPath,
  /** Only a browser: save all that came in with a transfer, again. */
  save: host.save,
  /** Show a received file in the file manager. */
  freeSpace: host.freeSpace,
  revealPath: host.revealPath,
  restartApp: host.restart,
  takePendingDeepLinks: host.takeLinks,
  takePendingShare: host.takeShared,
  peerSas: (peer: string) => call<string>('peer_sas', { peer }),
  createCode: (ttlSecs?: number | null) =>
    call<CodeWithQr>('create_code', { ttlSecs: ttlSecs ?? null }),
  /** Add who a link or code is from: opened, typed or scanned. */
  addBy: async (from: string | Scanned) => {
    const it = typeof from === 'string' ? parseScanned(from) : from;
    if (!it) throw "That isn't a FileShare code or link.";
    // A link came from somewhere: it's as good as one that was opened.
    if (typeof from === 'string' && from.includes('://')) return (await api.openLink(it.uri ?? `fileshare://code/${(it as { code: string }).code}`)).peer;
    // A link with address hints pairs through them; a bare code through the
    // rendezvous server.
    return it.uri ? call<string>('import_qr', { uri: it.uri }) : call<string>('pair_code', { code: (it as { code: string }).code });
  },
  myQr: () => call<QrPayload>('my_qr'),
  getConfig: () => call<AppConfig>('get_config'),
  setConfig: (key: string, value: unknown) =>
    call<AppConfig>('set_config', { key, value }),
  previewOfferPaths: (destDir: string, relPaths: string[]) =>
    call<string[]>('preview_offer_paths', { destDir, relPaths }),
  callExt,
  /** Add who a link is from that was opened: anyone may have put it there. */
  openLink: (uri: string) => callExt<{ peer: string }>('link.open', { uri }),
  peopleList: () => callExt<Known[]>('people.list'),
  /** They're one person, reached the first way. */
  peopleJoin: (ways: string[]) => callExt<true>('people.join', { ways }),
  /** This one is someone else. */
  peopleSplit: (way: string) => callExt<true>('people.split', { way }),
  /** Take their files without asking, or not. */
  peopleAccept: (way: string, accept: boolean) => callExt<true>('people.accept', { way, accept }),
  groupsList: () => callExt<Group[]>('groups.list'),
  groupsCreate: (name: string, people: string[]) => callExt<{ to: string }>('groups.create', { name, people }),
  /** Only one the user made. Who said no is asked again if they're added. */
  groupsChange: (group: string, what: { name?: string; add?: string[]; remove?: string[] }) =>
    callExt<true>('groups.change', { group, ...what }),
  groupsAnswer: (group: string, yes: boolean) => callExt<true>('groups.answer', { group, yes }),
  /** The user knows by now that these are in it: only then they're sent anything. */
  groupsSeen: (group: string, people: string[]) => callExt<true>('groups.seen', { group, people }),
  /** One the user made ends with that. */
  groupsLeave: (group: string) => callExt<true>('groups.leave', { group }),
  moduleList: () => callExt<Module[]>('module.list'),
  moduleWords: () => callExt<ModuleWords>('module.interface'),
  /** Not in the App Store's version: Apple reviews what's in there. */
  moduleCanAdd: () => callExt<boolean>('module.can_add'),
  /** Get a module to look at; `moduleInstall` with its token installs it. */
  moduleFetch: (from: string) => callExt<ModuleOffer>('module.fetch', { from }),
  moduleInstall: (token: number) => callExt<null>('module.install', { token }),
  /** If it isn't gone yet, its helper goes first, which takes the user's password. */
  moduleRemove: (id: string) => callExt<{ removed: boolean }>('module.remove', { id }),
  moduleChoose: (id: string, what: { trusted?: boolean; folders?: string[]; always?: boolean }) =>
    callExt<null>('module.choose', { id, ...what }),
  /** How it goes is in the module's `helper`. */
  moduleHelper: (id: string, on: boolean) => callExt<null>('module.helper', { id, on }),
  /** `on` for a switch, `text` for one that needs it. */
  moduleAct: (id: string, action: string, how: { on?: boolean; text?: string } = {}) =>
    callExt<null>('module.act', { id, action, ...how }),
  relayList: () => callExt<RelayListResponse>('relay.list'),
  relayDiscover: () => callExt<{ discovered: RelayInfo[] }>('relay.discover'),
  relayStar: (url: string, starred: boolean) =>
    callExt<{ url: string; starred: boolean }>('relay.star', { url, starred }),
  relaySetGroups: (groups: string[]) =>
    callExt<{ groups: string[] }>('relay.groups.set', { groups }),
  relayAdd: (spec: string) => callExt<{ spec: string; url: string }>('relay.add', { spec }),
  relayRemove: (url: string) => callExt<{ removed: boolean }>('relay.remove', { url }),
  relayStatus: () => callExt<RelayStatusResponse>('relay.status'),
  relayPassIssue: (params: {
    subject?: string | null;
    common?: boolean;
    group?: string | null;
    days?: number;
    label?: string | null;
  }) => callExt<{ pass: string; info: RelayPassInfo }>('relay.pass.issue', params),
  relayPassAdd: (pass: string) => callExt<RelayPassInfo>('relay.pass.add', { pass }),
  relayPassRemove: ({ index, id }: RelayPassInfo) =>
    callExt<RelayPassInfo>('relay.pass.remove', { index, id }),
  identitiesList: () => callExt<IdentitiesListResponse>('identities.list'),
  identitiesCreate: (label: string, slug?: string | null) =>
    callExt<IdentityInfo>('identities.create', { label, slug: slug ?? null }),
  identitiesRename: (slug: string, label: string) =>
    callExt<IdentityInfo>('identities.rename', { slug, label }),
  identitiesDelete: (slug: string) => callExt<{ deleted: string }>('identities.delete', { slug }),
  identitiesSetDefault: (slug: string) =>
    callExt<{ default: string }>('identities.set_default', { slug }),
};

/** Built for the browser: a FileShare server's own page. */
export const isWeb = import.meta.env.MODE === 'web';

export { baseName } from './format';
export const {
  mayNotify,
  askToNotify,
  isMac,
  isMobile,
  canPickFolder,
  pickFilesOrFolders,
  pickDestinationFolder,
  listenBackendEvents,
  listenConnection,
  listenDeepLinks,
  listenShared,
  listenTraySend,
  listenOpenOffer,
  listenDragDrop,
} = host;
