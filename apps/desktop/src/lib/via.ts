// Which network a transfer or person uses, as the app names it:
// plain Blip (the other side runs a Blip app), FileShare over Blip (both
// run FileShare and found each other through Blip), Bluetooth (any device's
// "Send via Bluetooth"), or FileShare.
import { writable } from 'svelte/store';
import type { BlipPerson, TransferSummary } from './types';

export type Via = 'Blip' | 'FileShare over Blip' | 'Bluetooth' | 'FileShare';

/** FileShare peer IDs of Blip people's devices that run FileShare. */
export const linkedPeers = writable<Set<string>>(new Set());

export function linkedOf(people: BlipPerson[]): Set<string> {
  return new Set(people.flatMap((p) => p.fileshare_peers ?? []));
}

export function transferVia(t: Pick<TransferSummary, 'peer' | 'peer_fingerprint'>, linked: Set<string>): Via {
  if (t.peer_fingerprint.startsWith('blip://')) return 'Blip';
  if (t.peer_fingerprint.startsWith('bluetooth://')) return 'Bluetooth';
  return linked.has(t.peer) ? 'FileShare over Blip' : 'FileShare';
}

/** Who's on the other end of a transfer, for people to read. */
export function peerLabel(t: Pick<TransferSummary, 'peer_name' | 'peer_fingerprint'>): string {
  const name = t.peer_name?.trim();
  if (name) return name;
  if (t.peer_fingerprint.startsWith('blip://')) return 'Blip device';
  if (t.peer_fingerprint.startsWith('bluetooth://')) return 'Bluetooth device';
  return `Device ${t.peer_fingerprint.slice(0, 6)}`;
}

export function personVia(p: BlipPerson): Via {
  return p.fileshare_peers?.length ? 'FileShare over Blip' : 'Blip';
}
