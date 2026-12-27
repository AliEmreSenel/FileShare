// Groups: several people who are sent the same at once, and pass on to each
// other what they have, if they agreed to that.
import { describeFiles, donePct, formatBytes, formatEta, formatSpeed } from './format';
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
export const isLive = (t: TransferSummary) => ['awaiting_decision', 'active', 'offered'].includes(t.status.state);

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
export function progressOf(all: TransferSummary[], speed: number): { pct: number | null; line: string; failed: boolean } {
  const live = all.filter(isLive);
  const have = all.filter((t) => t.status.state === 'completed');
  const looking = live.filter((t) => t.listing);
  const how = [live.length > 0 && looking.length === live.length ? 'looking for the files' : `${have.length} of ${all.length} have it`];
  const count = (n: number, what: string) => n > 0 && how.push(`${n} ${what}`);
  const asked = live.filter((t) => t.status.state === 'offered' && !t.listing).length;
  count(asked, asked === 1 ? "hasn't answered" : "haven't answered");
  count(live.filter((t) => t.waits?.length).length, 'waiting');
  const without = all.length - live.length - have.length;
  count(without, without === 1 ? "doesn't get it" : "don't get it");
  if (speed > 0) how.push(formatSpeed(speed));
  return {
    pct: live.length > looking.length ? [...live, ...have].reduce((sum, t) => sum + donePct(t), 0) / (live.length + have.length) : null,
    line: `${describeFiles(all[0])} · ${how.join(' · ')}`,
    failed: all.some((t) => t.status.state === 'cancelled' && !!t.status.reason),
  };
}

/** Many transfers in one line: how far those are that aren't over. */
export function summed(all: TransferSummary[], speed: number): { pct: number | null; line: string } {
  const live = all.filter(isLive);
  const sum = (of: TransferSummary[], what: 'bytes_done' | 'bytes_total') => of.reduce((n, t) => n + t[what], 0);
  if (live.length === 0) return { pct: null, line: formatBytes(sum(all, 'bytes_total')) };
  const [done, total] = [sum(live, 'bytes_done'), sum(live, 'bytes_total')];
  const line = [`${formatBytes(done)} of ${formatBytes(total)}`];
  if (speed > 0) line.push(formatSpeed(speed), `${formatEta((total - done) / speed)} left`);
  if (live.length < all.length) line.unshift(`${live.length} going`);
  return { pct: total > 0 ? (done / total) * 100 : 0, line: line.join(' · ') };
}
