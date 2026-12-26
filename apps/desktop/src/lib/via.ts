// Which way a transfer goes, as the app names it: FileShare, a module (the
// other side runs something else), or FileShare over a module (both run
// FileShare and found each other through it).
import { writable } from 'svelte/store';
import type { AppConfig, Module, TransferSummary } from './types';

export const modules = writable<Module[]>([]);

type Address = Pick<TransferSummary, 'peer_fingerprint'>;

/** Not with another FileShare: such transfers come whole and have no safety words. */
export const isForeign = (t: Address) => t.peer_fingerprint.includes('://');

/** A module's addresses start with its id. */
const moduleOf = (t: Address, modules: Module[]) =>
  modules.find((p) => t.peer_fingerprint.startsWith(`${p.id}://`));

const can = (what: 'pause' | 'retry') => (t: Address, modules: Module[]) =>
  !isForeign(t) || !!moduleOf(t, modules)?.capabilities.includes(what);
export const canPause = can('pause');
export const canRetry = can('retry');

/** Transfers whose files the browser is about to get. */
export const saving = writable<ReadonlySet<string>>(new Set());

/** The module through which a FileShare device is reached. */
export const linkedBy = (peer: string, modules: Module[]) =>
  modules.find((p) => p.view.people.some((d) => d.peers.includes(peer)));

const nameOf = (t: Address, modules: Module[]) =>
  moduleOf(t, modules)?.name ?? t.peer_fingerprint.split('://')[0];

export function transferVia(t: Pick<TransferSummary, 'peer' | 'peer_fingerprint'>, modules: Module[]): string {
  if (isForeign(t)) return nameOf(t, modules);
  const by = linkedBy(t.peer, modules);
  return by ? `FileShare over ${by.name}` : 'FileShare';
}

/** What the picture of who's on the other end is made from: the same as in the
 * list of people, where a module's are known by their address. */
export function seedOf(t: Pick<TransferSummary, 'peer' | 'peer_fingerprint'>, modules: Module[]): string {
  if (isForeign(t)) return t.peer_fingerprint;
  return linkedBy(t.peer, modules)?.view.people.find((d) => d.peers.includes(t.peer))?.to ?? t.peer;
}

/** A device that has no name. */
export const unnamed = (peer: string | null) => `Device ${(peer ?? '').slice(0, 6)}`;

/** Who's on the other end of a transfer, for people to read: the same as in
 * the list of people. */
export function peerLabel(t: Pick<TransferSummary, 'peer' | 'peer_name' | 'peer_fingerprint'>, modules: Module[]): string {
  const name = t.peer_name?.trim();
  if (name) return name;
  return isForeign(t) ? `${nameOf(t, modules)} device` : unnamed(t.peer);
}

/** The modules that change what's sent to someone, besides FileShare's own.
 * What only happens on the way takes FileShare at the other end. */
export const changers = (all: Module[], toModule: boolean) =>
  all.filter(
    (m) =>
      m.always !== undefined &&
      (m.capabilities.includes('prepare') || (!toModule && m.capabilities.includes('pack'))),
  );

export interface Switch {
  /** The setting it changes. */
  key: string;
  on: boolean;
  title: string;
  detail: string;
}

/** The parts of this FileShare that find devices and connect to them, for the
 * settings: those with a switch of their own. */
export function waysToConnect(modules: Module[], cfg: Pick<AppConfig, 'discovery' | 'transports'>): Switch[][] {
  const switches = (section: 'discovery' | 'transports', type: Module['type']): Switch[] => {
    const all: Record<string, unknown> = { ...cfg[section] };
    return modules
      .filter((m) => m.built_in && m.type === type && typeof all[m.id] === 'boolean')
      .map((m) => ({ key: `${section}.${m.id}`, on: all[m.id] === true, title: m.name, detail: m.description }));
  };
  const relay = { key: 'transports.relay', on: cfg.transports.relay, title: 'Relays', detail: 'When nothing else works.' };
  return [switches('discovery', 'discovery'), [...switches('transports', 'transport'), relay]];
}
