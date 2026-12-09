// Which network a transfer or person uses, as the app names it:
// plain Blip (the other side runs a Blip app), FileShare over Blip (both
// run FileShare and found each other through Blip), or FileShare.
import { writable } from 'svelte/store';
import type { BlipPerson, TransferSummary } from './types';

export type Via = 'Blip' | 'FileShare over Blip' | 'FileShare';

/** FileShare peer IDs of Blip people's devices that run FileShare. */
export const linkedPeers = writable<Set<string>>(new Set());

export function linkedOf(people: BlipPerson[]): Set<string> {
  return new Set(people.flatMap((p) => p.fileshare_peers ?? []));
}

export function transferVia(t: Pick<TransferSummary, 'peer' | 'peer_fingerprint'>, linked: Set<string>): Via {
  if (t.peer_fingerprint.startsWith('blip://')) return 'Blip';
  return linked.has(t.peer) ? 'FileShare over Blip' : 'FileShare';
}

export function personVia(p: BlipPerson): Via {
  return p.fileshare_peers?.length ? 'FileShare over Blip' : 'Blip';
}
