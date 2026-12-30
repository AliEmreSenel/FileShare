// Who's who: one person may be reached as several FileShare devices and
// through modules. The background service says which belong together
// (`people.list`), so that every app that uses it has it the same.
import { writable } from 'svelte/store';
import type { Known, Module, Person, TransferSummary } from './types';
import { isForeign, transferVia } from './via';

/** Everyone the user knows. */
export const people = writable<Person[]>([]);

/** What lists call the network of one way to reach someone. */
export const network = (way: Person) => way.module?.of.name ?? 'FileShare';

/** Those of all ways to reach someone. */
export const networks = (p: Person) => [...new Set((p.ways ?? [p]).map(network))].join(' · ');
/** Whether it has to be said which one is meant. */
export const hasSeveral = (p: Person) => new Set((p.ways ?? []).map(network)).size > 1;

/** One way to reach someone, where it's shown next to the others: its network
 * only if they aren't all of one. */
export function wayLabel(way: Person, all: Person[]) {
  const one = all.every((w) => network(w) === network(way));
  const label = (w: Person) => {
    const its = w.module ? w.module.detail : w.name;
    return [(!one || !its) && network(w), its].filter(Boolean).join(' · ');
  };
  const same = all.filter((w) => label(w) === label(way)).length > 1;
  return same ? `${label(way)} (${way.module ? way.way : way.way.slice(0, 6)})` : label(way);
}

/** `person`, reached another way for once. */
export const through = (person: Person, way: Person): Person => ({ ...way, key: person.key, name: person.name, online: person.online, ways: person.ways });

/** The device whose name is what the user calls someone, if there's any: the one
 * they named before. */
export function nameOf(ways: Person[]): string | null {
  const devices = ways.filter((w) => w.peer?.peer).sort((a, b) => (a.way < b.way ? -1 : 1));
  return (devices.find((w) => w.peer!.nickname) ?? devices[0])?.peer!.peer ?? null;
}

/** What to call whoever others were just found to be the same as, unless they're
 * called that `now`. */
export function nameFor(person: Person, now?: Known): string | null {
  const name = person.plain ?? person.name;
  return name === (now?.plain ?? now?.name) ? null : name;
}

/** Each of these ways to reach someone as the person it leads to. */
export function together(all: Person[], known: Known[]): Person[] {
  const left = new Map(all.map((p) => [p.way, p]));
  const out: Person[] = [];
  for (const { name, plain, accepts, ways: group } of known) {
    const ways = group.flatMap(({ to, sure }) => {
      const way = left.get(to);
      return way ? [{ ...way, accepts, sure }] : [];
    });
    ways.forEach((p) => left.delete(p.way));
    if (ways.length === 0) continue;
    const they = { ...ways[0], name: name ?? ways[0].name, ...(plain && { plain }) };
    // Whichever is used: it's also what their picture is made from.
    const key = ways.map((w) => w.key).sort()[0];
    out.push(ways.length < 2 ? they : { ...they, key, ways });
  }
  return [...out, ...left.values()];
}

/** Whether a person is the one that's known by `key`, or that `key` leads to:
 * theirs changes with the ways to reach them. */
export const isKeyed = (key: string) => (p: Person) =>
  [p, ...(p.ways ?? [])].some((w) => w.key === key || w.way === key);

type With = Pick<TransferSummary, 'peer' | 'peer_fingerprint'>;

/** Who's on the other end of a transfer. A module's address is that of an
 * account, and maybe of a device of theirs. */
export function personOf(t: With, people: Person[]): Person | undefined {
  const at = isForeign(t) ? t.peer_fingerprint : t.peer;
  const leads = (p: Person) => p.way === at || (isForeign(t) && at.startsWith(`${p.way}/`));
  return people.find((p) => (p.ways ?? [p]).some(leads));
}

/** What the picture of who's on the other end is made from: the same as in the
 * list of people. */
export const seedOf = (t: With, people: Person[]) =>
  personOf(t, people)?.key ?? (isForeign(t) ? t.peer_fingerprint : t.peer);

/** Which network a transfer goes over, where that has to be said: FileShare is
 * only one if they're also reached another way. */
export function viaOf(t: With, people: Person[], modules: Module[]): string | null {
  const they = personOf(t, people);
  return isForeign(t) || (they && hasSeveral(they)) ? transferVia(t, modules) : null;
}

/** Transfers with the names the user knows people by. */
export const named = (all: TransferSummary[], people: Person[]) =>
  all.map((t) => {
    const name = personOf(t, people)?.name;
    return name && name !== t.peer_name ? { ...t, peer_name: name } : t;
  });
