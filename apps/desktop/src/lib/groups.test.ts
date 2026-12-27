import { describe, expect, it } from 'vitest';
import { asPerson, bundles, everyoneIn, inGroups, listed, progressOf, said, summed } from './groups';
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
  type State = TransferSummary['status']['state'];
  const sent = (id: string, state: State = 'active', o: object = {}, shared: string | null = 's') =>
    ({
      id,
      role: 'Sender',
      status: { state, reason: '' },
      peer_fingerprint: 'x',
      files: [{ path: 'a.mov' }],
      counts: { files: 1, done: 0, without: 0 },
      bytes_total: 100,
      bytes_done: 0,
      shared: shared && { id: shared, others: 0, here: 0 },
      ...o,
    }) as unknown as TransferSummary;

  it('is one', () => {
    const all = [sent('1'), sent('2', 'active', {}, null), sent('3'), sent('4', 'active', {}, 't')];
    expect(bundles(all).map((b) => b.all.map((t) => t.id))).toEqual([['1', '3'], ['2'], ['4']]);
    // What comes in is from one, whoever passes it on: also if it's sent on to others.
    const both = bundles([sent('1', 'active', { role: 'Receiver' }), sent('2')]);
    expect(new Set(both.map((b) => b.key)).size).toBe(2);
  });

  it('is as far as all of them', () => {
    const looks = { listing: { files: 3, done: 0, without: 0 } };
    const line = (...all: TransferSummary[]) => progressOf(all, 0);
    expect(line(sent('1', 'offered', looks), sent('2', 'offered', looks))).toEqual({ pct: null, line: 'a.mov · looking for the files', failed: false });
    const some = [sent('1', 'completed'), sent('2', 'active', { bytes_done: 20 }), sent('3', 'offered')];
    expect(line(...some)).toEqual({ pct: 40, line: "a.mov · 1 of 3 have it · 1 hasn't answered", failed: false });
    const no = sent('4', 'rejected');
    expect(line(...some, no).pct).toBe(40);
    expect(line(...some, no).line).toContain("1 of 4 have it · 1 hasn't answered · 1 doesn't get it");
    expect(line(sent('1', 'completed'), no)).toMatchObject({ pct: null, failed: false });
    expect(line(sent('1', 'cancelled'), no).failed).toBe(false);
    expect(line(sent('1', 'cancelled', { status: { state: 'cancelled', reason: 'gone' } }), no).failed).toBe(true);
  });

  it('can be a line for many', () => {
    const over = [sent('1', 'completed'), sent('2', 'rejected')];
    expect(summed(over, 0)).toEqual({ pct: null, line: '200 B' });
    const all = [...over, sent('3', 'active', { bytes_done: 20 }), sent('4', 'offered')];
    expect(summed(all, 60)).toEqual({ pct: 10, line: '2 going · 20 B of 200 B · 60 B/s · 3s left' });
    expect(summed([sent('1', 'active', { bytes_total: 0 })], 0)).toEqual({ pct: 0, line: '0 B of 0 B' });
  });
});
