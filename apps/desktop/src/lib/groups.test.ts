import { describe, expect, it } from 'vitest';
import { asPerson, bundles, everyoneIn, inGroups, listed, progressOf, said } from './groups';
import type { Group, Person, TransferSummary } from './types';

const person = (way: string, o: Partial<Person> = {}): Person => ({ key: way, way, kind: 'device', name: way, online: false, verified: false, peer: { peer: way } as Person['peer'], ...o });
const mail = person('mail://ann', { kind: 'module', peer: undefined, module: {} as Person['module'] });

describe('groups', () => {
  const group: Group = { to: 'group://1', name: 'Us', asks: false, owner: { to: 'k1', shares: true }, people: [{ to: 'k2', shares: true }] };

  it('can be sent to like a person', () => {
    expect(everyoneIn(group).map((p) => p.to)).toEqual(['k1', 'k2']);
    expect(asPerson(group, [person('k1')])).toMatchObject({ way: 'group://1', kind: 'group', name: 'Us', online: false });
    expect(asPerson(group, [person('k1'), person('k2', { online: true })]).online).toBe(true);
  });

  it('has people as what can pass files on, if there is any', () => {
    const phone = person('k1');
    expect(inGroups(phone)).toBe('k1');
    expect(inGroups(mail)).toBe('mail://ann');
    expect(inGroups({ ...mail, ways: [mail, phone] })).toBe('k1');
    expect(inGroups(asPerson(group, []))).toBeNull();
    // One whose device isn't known yet.
    expect(inGroups(person('h', { peer: { peer: null } as Person['peer'] }))).toBeNull();
  });

  it('says what became of an invitation', () => {
    const all = [{ shares: true }, { shares: false }, { unheard: true }, {}].map((o) => said({ to: 'k', ...o }));
    expect(new Set(all).size).toBe(4);
    expect(said({ to: 'mail://ann', unheard: true })).toBe('Gets files from you');
  });

  it('lists names', () => {
    expect([['a'], ['a', 'b'], ['a', 'b', 'c'], ['a', 'b', 'c', 'd']].map(listed)).toEqual(['a', 'a and b', 'a, b and c', 'a, b and 2 others']);
  });
});

describe('what was sent to several', () => {
  const sent = (id: string, o: Partial<TransferSummary> = {}, shared: string | null = 's') =>
    ({
      id,
      role: 'Sender',
      status: 'Active',
      peer_fingerprint: 'x',
      files: [{ path: 'a.mov' }],
      bytes_total: 100,
      bytes_done: 0,
      shared: shared && { id: shared, others: 0, here: 0, got: 0, given: 0 },
      ...o,
    }) as TransferSummary;

  it('is one', () => {
    const all = [sent('1'), sent('2', {}, null), sent('3'), sent('4', {}, 't')];
    expect(bundles(all).map((b) => b.all.map((t) => t.id))).toEqual([['1', '3'], ['2'], ['4']]);
    // What comes in is from one, whoever passes it on: also if it's sent on to others.
    const both = bundles([sent('1', { role: 'Receiver' }), sent('2')]);
    expect(new Set(both.map((b) => b.key)).size).toBe(2);
  });

  it('is as far as all of them', () => {
    const reading = { preparing: { bytes_done: 50, bytes_total: 100, files_done: 0, files_total: 1, current: null } };
    const line = (...all: TransferSummary[]) => progressOf(all, 0);
    expect(line(sent('1', { status: 'Offered', ...reading }), sent('2', { status: 'Offered', ...reading }))).toEqual({ pct: 50, line: 'a.mov · preparing', failed: false, hashing: true });
    const some = [sent('1', { status: 'Completed' }), sent('2', { bytes_done: 20 }), sent('3', { status: 'Offered' })];
    expect(line(...some)).toEqual({ pct: 40, line: "a.mov · 1 of 3 have it · 1 hasn't answered", failed: false, hashing: false });
    const no = sent('4', { status: { Rejected: { reason: '' } } });
    expect(line(...some, no).pct).toBe(40);
    expect(line(...some, no).line).toContain("1 of 4 have it · 1 hasn't answered · 1 doesn't get it");
    expect(line(sent('1', { status: 'Completed' }), no)).toMatchObject({ pct: null, failed: false });
    expect(line(sent('1', { status: { Failed: { reason: '' } } }), no).failed).toBe(true);
  });
});
