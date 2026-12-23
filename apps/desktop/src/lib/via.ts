// Which network a transfer or person uses, as the app names it:
// plain Blip (the other side runs a Blip app), FileShare over Blip (both
// run FileShare and found each other through Blip), Bluetooth (any device's
// "Send via Bluetooth"), a plugin by its name, or FileShare.
import { writable } from 'svelte/store';
import type { BlipPerson, TransferSummary } from './types';

export type Via = 'Blip' | 'FileShare over Blip' | 'Bluetooth' | 'FileShare';

/** The installed plugins' names by id, which is what their addresses start with. */
export const pluginNames = writable<Record<string, string>>({});

/** FileShare peer IDs of Blip people's devices that run FileShare. */
export const linkedPeers = writable<Set<string>>(new Set());

export function linkedOf(people: BlipPerson[]): Set<string> {
  return new Set(people.flatMap((p) => p.fileshare_peers ?? []));
}

type Address = Pick<TransferSummary, 'peer_fingerprint'>;

/** Not with another FileShare: such transfers come whole and have no safety words. */
export const isForeign = (t: Address) => t.peer_fingerprint.includes('://');

export const canPause = (t: Address) => !isForeign(t) || t.peer_fingerprint.startsWith('blip://');

export function transferVia(
  t: Pick<TransferSummary, 'peer' | 'peer_fingerprint'>,
  linked: Set<string>,
  plugins: Record<string, string> = {},
): string {
  if (t.peer_fingerprint.startsWith('blip://')) return 'Blip';
  if (t.peer_fingerprint.startsWith('bluetooth://')) return 'Bluetooth';
  if (isForeign(t)) {
    const id = t.peer_fingerprint.split('://')[0];
    return plugins[id] ?? id;
  }
  return linked.has(t.peer) ? 'FileShare over Blip' : 'FileShare';
}

/** Who's on the other end of a transfer, for people to read. */
export function peerLabel(t: Pick<TransferSummary, 'peer_name' | 'peer_fingerprint'>): string {
  const name = t.peer_name?.trim();
  if (name) return name;
  if (t.peer_fingerprint.startsWith('blip://')) return 'Blip device';
  if (t.peer_fingerprint.startsWith('bluetooth://')) return 'Bluetooth device';
  if (isForeign(t)) return 'Unnamed device';
  return `Device ${t.peer_fingerprint.slice(0, 6)}`;
}

export function personVia(p: BlipPerson): Via {
  return p.fileshare_peers?.length ? 'FileShare over Blip' : 'Blip';
}
