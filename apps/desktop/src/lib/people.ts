// Who's who: one person may be reached as several FileShare devices and
// through modules. The background service says which belong together
// (`people.list`), so that every app that uses it has it the same.
import { writable } from 'svelte/store';
import type { Person, TransferSummary, Who } from './types';
import { isForeign } from './via';

/** Everyone the user knows. */
export const people = writable<Person[]>([]);

/** What lists call the network of one way to reach someone. */
export const network = (way: Person) => way.module?.of.name ?? 'FileShare';

/** Those of all ways to reach someone. */
export const networks = (p: Person) => [...new Set((p.ways ?? [p]).map(network))].join(' · ');

/** One way to reach someone, where it's shown next to the others. */
export const wayLabel = (way: Person) =>
  [network(way), way.module ? way.module.detail : way.name].filter(Boolean).join(' · ');

/** `person`, reached another way for once. */
export const through = (person: Person, way: Person): Person => ({ ...way, key: person.key, name: person.name, online: person.online, ways: person.ways });

/** Whose name someone goes by, whichever way is used: the one the user gave
 * them, or else that of an account rather than a device. */
export function namesake(ways: Person[]): Person {
  const all = [...ways].sort((a, b) => (a.key < b.key ? -1 : 1));
  return all.find((w) => w.peer?.nickname) ?? all.find((w) => w.module) ?? all[0];
}

/** Each of these ways to reach someone as the person it leads to. */
export function together(all: Person[], who: Who): Person[] {
  const left = new Map(all.map((p) => [p.way, p]));
  const out: Person[] = [];
  for (const group of who.people) {
    const ways = group.flatMap((w) => left.get(w) ?? []);
    ways.forEach((p) => left.delete(p.way));
    if (ways.length < 2) {
      out.push(...ways);
      continue;
    }
    out.push({
      ...ways[0],
      // Whichever is used: it's also what their picture is made from.
      key: ways.map((w) => w.key).sort()[0],
      name: namesake(ways).name,
      online: ways.some((w) => w.online),
      ways,
    });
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

/** Transfers with the names the user knows people by. */
export const named = (all: TransferSummary[], people: Person[]) =>
  all.map((t) => {
    const name = personOf(t, people)?.name;
    return name && name !== t.peer_name ? { ...t, peer_name: name } : t;
  });
