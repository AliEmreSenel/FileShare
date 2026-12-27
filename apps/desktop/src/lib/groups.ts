// Groups: several people who are sent the same at once, and pass on to each
// other what they have, if they agreed to that.
import { describeFiles, donePct, formatSpeed, hashingOf } from './format';
import { isKeyed } from './people';
import type { Group, GroupPerson, Person, TransferSummary } from './types';
import { unnamed } from './via';

/** Everyone in it but the user. */
export const everyoneIn = (g: Group): GroupPerson[] => (g.owner ? [g.owner, ...g.people] : g.people);

export const nameIn = (p: GroupPerson) => p.name ?? (p.to.includes('://') ? 'Someone' : unnamed(p.to));

/** Whom its maker let in since the user last heard who's in it. */
export const newIn = (g: Group): GroupPerson[] => g.people.filter((p) => p.new);

/** Whom files can be sent to at once, as one of those they can be sent to. */
export const asPerson = (g: Group, people: Person[]): Person => ({
  key: g.to,
  way: g.to,
  kind: 'group',
  name: g.name,
  online: everyoneIn(g).some((p) => people.find(isKeyed(p.to))?.online),
  verified: false,
  group: g,
});

/** What someone's in a group as: only a FileShare device can pass on what it's
 * sent. Null if they can't be in one. */
export function inGroups(p: Person): string | null {
  if (p.group) return null;
  const ways = p.ways ?? [p];
  return ways.find((w) => w.peer?.peer)?.way ?? ways.find((w) => w.module)?.way ?? null;
}

/** `Ann`, `Ann and Bob`, `Ann, Bob and 3 others` */
export function listed(names: string[]): string {
  if (names.length < 3) return names.join(' and ');
  if (names.length === 3) return `${names[0]}, ${names[1]} and ${names[2]}`;
  return `${names[0]}, ${names[1]} and ${names.length - 2} others`;
}

/** What's known of someone in a group of the user's. */
export function said(p: GroupPerson): string {
  if (p.to.includes('://')) return 'Gets files from you';
  if (p.shares) return 'Joined';
  if (p.shares === false) return `${p.left ? 'Left' : "Didn't join"}, gets files from you`;
  return p.unheard ? "Hasn't seen the invitation yet" : "Hasn't answered yet";
}

/** Whether it's still going, or waits for an answer. */
export const isLive = (t: TransferSummary) => t.status === 'AwaitingDecision' || t.status === 'Active' || t.status === 'Offered';

/** What was sent to several at once is one thing, `key`. In the order of the
 * first of each. */
export type Bundle = { key: string; all: TransferSummary[] };
export function bundles(all: TransferSummary[]): Bundle[] {
  const out = new Map<string, TransferSummary[]>();
  for (const t of all) {
    const key = (t.role === 'Sender' && t.shared?.id) || t.id;
    const those = out.get(key);
    if (those) those.push(t);
    else out.set(key, [t]);
  }
  return [...out].map(([key, all]) => ({ key, all }));
}

/** How far it is with sending the same to several. */
export function progressOf(all: TransferSummary[], speed: number): { pct: number | null; line: string; failed: boolean; hashing: boolean } {
  const live = all.filter(isLive);
  const have = all.filter((t) => t.status === 'Completed');
  const going = [...live, ...have];
  const how = [`${have.length} of ${all.length} have it`];
  const count = (n: number, what: string) => n > 0 && how.push(`${n} ${what}`);
  const reading = live.filter((t) => t.preparing);
  const asked = live.filter((t) => t.status === 'Offered' && !t.preparing);
  if (live.length > 0 && reading.length === live.length) how[0] = 'preparing';
  count(asked.length, asked.length === 1 ? "hasn't answered" : "haven't answered");
  count(live.filter((t) => t.paused_local || t.paused_remote).length, 'paused');
  const without = all.length - going.length;
  count(without, without === 1 ? "doesn't get it" : "don't get it");
  if (speed > 0) how.push(formatSpeed(speed));
  return {
    pct: live.length > 0 ? going.reduce((sum, t) => sum + (t.status === 'Completed' ? 100 : t.status === 'Active' || t.preparing ? donePct(t) : 0), 0) / going.length : null,
    line: `${describeFiles(all[0])} · ${how.join(' · ')}`,
    failed: all.some((t) => typeof t.status === 'object' && 'Failed' in t.status),
    hashing: reading.length > 0 && live.every((t) => hashingOf(t) || t.status === 'Offered'),
  };
}
