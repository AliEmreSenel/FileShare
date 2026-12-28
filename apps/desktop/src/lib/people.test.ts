import { describe, expect, it } from 'vitest';
import { isKeyed, named, nameFor, nameOf, networks, personOf, seedOf, through, together, viaOf, wayLabel } from './people';
import type { Known, Module, PeerEntry, Person, TransferSummary } from './types';

const device = (way: string, name: string, o: Partial<Person> = {}, nickname = false): Person => ({
  key: `dev:${way}`,
  way,
  kind: 'device',
  name,
  online: false,
  verified: true,
  peer: { peer: way, name, nickname } as PeerEntry,
  ...o,
});
const mail = (way: string, name: string, o: Partial<Person> = {}): Person => ({
  key: way,
  way,
  kind: 'module',
  name,
  online: false,
  verified: false,
  module: { to: way, name, detail: 'a phone', of: { name: 'E-mail' } as Module } as Person['module'],
  ...o,
});
const [ann, phone, tablet, bob] = [mail('mail://ann', 'A. Smith'), device('k1', 'sftic4', { online: true }), device('k2', 'Ann', {}, true), mail('mail://bob', 'Bob')];
const all = [ann, phone, tablet, bob];
/** As the service says it: a name only where it isn't the first way's. */
const who = (...people: [string | undefined, ...string[]][]): Known[] =>
  people.map(([name, ...ways]) => ({ name, accepts: true, ways: ways.map((to) => ({ to, sure: to !== 'k1' })) }));

describe('people', () => {
  it('shows each once, by the name the user knows', () => {
    const [one, other, ...rest] = together(all, who(['Ann', 'mail://ann', 'k1', 'k2'], [undefined, 'mail://bob']));
    expect(rest).toEqual([]);
    expect(other).toEqual({ ...bob, accepts: true, sure: true });
    // Online by a way that isn't used doesn't get files there now.
    expect(one).toMatchObject({ way: 'mail://ann', name: 'Ann', online: false, module: ann.module, ways: [ann, phone, tablet] });
    expect(one.ways!.map((w) => w.sure)).toEqual([true, false, true]);
    expect(networks(one)).toBe('E-mail · FileShare');
    expect(networks(bob)).toBe('E-mail');
  });

  it('shows whom the service has not told of yet, and no one who is gone', () => {
    const now = together([bob, phone], who(['Ann', 'mail://ann', 'k1'], ['Kim', 'k3']));
    expect(now.map((p) => p.way)).toEqual(['k1', 'mail://bob']);
  });

  it('tells the ways to someone apart, and which one has their name', () => {
    const other = device('k3', 'sftic4');
    expect(wayLabel(phone, [phone, ann])).toBe('FileShare · sftic4');
    expect(wayLabel(phone, [phone, tablet])).toBe('sftic4');
    expect(wayLabel(phone, [phone, other])).toBe('sftic4 (k1)');
    expect(nameOf([ann, phone, tablet])).toBe('k2');
    expect(nameOf([other, phone])).toBe('k1');
    expect(nameOf([ann])).toBeNull();
  });

  it('tells people of one name apart, but never calls them that', () => {
    const [mine, other] = together([device('k1', 'Bob'), device('k2', 'Bob')], [
      { name: 'Bob (1a2b)', plain: 'Bob', accepts: false, ways: [{ to: 'k1', sure: true }] },
      { name: 'Bob (9f3c)', plain: 'Bob', accepts: false, ways: [{ to: 'k2', sure: true }] },
    ]);
    expect([mine.name, other.name]).toEqual(['Bob (1a2b)', 'Bob (9f3c)']);
    // They're one person: nobody else is called Bob by then.
    const ways = [mine, other].map((p) => ({ to: p.way, sure: true }));
    expect(nameFor(mine, { name: 'Bob', accepts: false, ways })).toBeNull();
    expect(nameFor(mine, { name: 'Bob (1a2b)', plain: 'Bob', accepts: false, ways })).toBeNull();
    expect(nameFor(mine, { name: 'Robert', accepts: false, ways })).toBe('Bob');
    expect(nameFor(phone, { name: 'Ann', accepts: false, ways })).toBe('sftic4');
  });

  it('keeps who someone is when they are reached another way', () => {
    const before = together(all, who(['A. Smith', 'mail://ann', 'k1']))[0];
    const after = together(all, who(['A. Smith', 'k1', 'mail://ann']))[0];
    expect(after.way).toBe('k1');
    expect(after).toMatchObject({ key: before.key, name: 'A. Smith' });
    const once = through(before, phone);
    expect(once).toMatchObject({ way: 'k1', name: before.name, key: before.key, ways: before.ways, peer: phone.peer });
    expect(once.module).toBeUndefined();
    for (const key of [ann.key, phone.key, 'k1']) expect([bob, before].find(isKeyed(key))).toBe(before);
  });

  it('names who is on the other end of a transfer', () => {
    const people = together(all, who(['Ann', 'mail://ann', 'k2']));
    const of = (peer: string, peer_fingerprint: string) => ({ peer, peer_fingerprint, peer_name: 'x' }) as TransferSummary;
    const [fromMail, fromDevice, fromBob, stranger] = [of('?', 'mail://ann/phone'), of('k2', 'AB'), of('?', 'mail://bob'), of('?', 'mail://bobby')];
    expect(personOf(fromMail, people)).toBe(people[0]);
    expect(seedOf(fromMail, people)).toBe(seedOf(fromDevice, people));
    expect(seedOf(stranger, people)).toBe('mail://bobby');
    // Where it has to be said: Ann is also reached another way, and two devices are one way.
    const modules = [{ id: 'mail', name: 'E-mail', view: { people: [] as unknown[] } }] as Module[];
    expect([fromMail, fromDevice, fromBob].map((t) => viaOf(t, people, modules))).toEqual(['E-mail', 'FileShare', 'E-mail']);
    expect(viaOf(fromDevice, together(all, who(['Ann', 'k1', 'k2'])), modules)).toBeNull();
    expect(viaOf(of('new', 'CD'), people, modules)).toBeNull();
    expect(named([fromMail, fromDevice, fromBob, stranger], people).map((t) => t.peer_name)).toEqual(['Ann', 'Ann', 'Bob', 'x']);
  });
});
