// Which way a transfer goes, as the app names it: FileShare, a plugin (the
// other side runs something else), or FileShare over a plugin (both run
// FileShare and found each other through it).
import { writable } from 'svelte/store';
import type { Plugin, TransferSummary } from './types';

export const plugins = writable<Plugin[]>([]);

type Address = Pick<TransferSummary, 'peer_fingerprint'>;

/** Not with another FileShare: such transfers come whole and have no safety words. */
export const isForeign = (t: Address) => t.peer_fingerprint.includes('://');

/** A plugin's addresses start with its id. */
const pluginOf = (t: Address, plugins: Plugin[]) =>
  plugins.find((p) => t.peer_fingerprint.startsWith(`${p.id}://`));

export const canPause = (t: Address, plugins: Plugin[]) => !isForeign(t) || !!pluginOf(t, plugins)?.pauses;

/** The plugin through which a FileShare device is reached. */
export const linkedBy = (peer: string, plugins: Plugin[]) =>
  plugins.find((p) => p.view.people.some((d) => d.peers.includes(peer)));

const nameOf = (t: Address, plugins: Plugin[]) =>
  pluginOf(t, plugins)?.name ?? t.peer_fingerprint.split('://')[0];

export function transferVia(t: Pick<TransferSummary, 'peer' | 'peer_fingerprint'>, plugins: Plugin[]): string {
  if (isForeign(t)) return nameOf(t, plugins);
  const by = linkedBy(t.peer, plugins);
  return by ? `FileShare over ${by.name}` : 'FileShare';
}

/** Who's on the other end of a transfer, for people to read. */
export function peerLabel(t: Pick<TransferSummary, 'peer_name' | 'peer_fingerprint'>, plugins: Plugin[]): string {
  const name = t.peer_name?.trim();
  if (name) return name;
  return isForeign(t) ? `${nameOf(t, plugins)} device` : `Device ${t.peer_fingerprint.slice(0, 6)}`;
}
