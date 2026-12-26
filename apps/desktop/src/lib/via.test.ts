import { describe, expect, it } from 'vitest';
import { canPause, changers, peerLabel, seedOf, transferVia, waysToConnect } from './via';
import type { AppConfig, Module } from './types';

const mail: Module = {
  id: 'mail',
  name: 'E-mail',
  version: '1',
  description: '',
  type: 'transfer',
  interface: '1.0',
  capabilities: ['send', 'pause'],
  needs: [],
  uses: [],
  built_in: false,
  on: true,
  always: true,
  helper: null,
  view: {
    problem: null,
    note: null,
    people: [
      { to: 'mail://a', name: 'A', detail: '', online: true, contact: true, peers: ['fs1'], actions: [] },
    ],
    actions: [],
  },
};
const modules: Module[] = [mail, { ...mail, id: 'fax', name: 'Fax', capabilities: [], view: { ...mail.view, people: [] } }];

describe('via', () => {
  it('names the way a transfer goes', () => {
    expect(transferVia({ peer: 'x', peer_fingerprint: 'mail://a' }, modules)).toBe('E-mail');
    expect(transferVia({ peer: 'x', peer_fingerprint: 'mail://a' }, [])).toBe('mail');
    expect(transferVia({ peer: 'fs1', peer_fingerprint: 'ab12' }, modules)).toBe('FileShare over E-mail');
    expect(transferVia({ peer: 'fs2', peer_fingerprint: 'cd34' }, modules)).toBe('FileShare');
  });

  it('gives someone the same picture as in the list of people', () => {
    expect(seedOf({ peer: 'x', peer_fingerprint: 'mail://a' }, modules)).toBe('mail://a');
    expect(seedOf({ peer: 'fs1', peer_fingerprint: 'ab12' }, modules)).toBe('mail://a');
    expect(seedOf({ peer: 'fs2', peer_fingerprint: 'cd34' }, modules)).toBe('fs2');
  });

  it('never shows an address as a name', () => {
    expect(peerLabel({ peer: '', peer_name: null, peer_fingerprint: 'fax://12' }, modules)).toBe('Fax device');
    expect(peerLabel({ peer: '', peer_name: 'My Phone', peer_fingerprint: 'fax://12' }, modules)).toBe('My Phone');
    expect(peerLabel({ peer: 'sftic4xy', peer_name: '', peer_fingerprint: 'AB12CD34' }, modules)).toBe('Device sftic4');
  });

  it('knows which modules change what is sent', () => {
    const can = (id: string, ...capabilities: Module['capabilities']): Module => ({ ...mail, id, capabilities });
    const own = { ...can('zstd', 'pack'), always: undefined };
    const all = [mail, can('photos', 'prepare'), can('secret', 'pack'), can('sort', 'finish'), own];
    const ids = (toModule: boolean) => changers(all, toModule).map((m) => m.id);
    expect(ids(false)).toEqual(['photos', 'secret']);
    expect(ids(true)).toEqual(['photos']);
  });

  it('has a switch for every part that connects, and only those there are', () => {
    const own = (id: string, type: Module['type']): Module => ({ ...mail, id, type, name: id.toUpperCase(), built_in: true });
    const all = [own('lan', 'discovery'), own('ice', 'transport'), own('new', 'transport'), own('relay', 'service'), mail];
    const cfg = { discovery: { lan: true, kad: true }, transports: { ice: false, relay: true, tcp_bind: '' } };
    const groups = waysToConnect(all, cfg as unknown as AppConfig);
    expect(groups.map((g) => g.map((s) => [s.key, s.on]))).toEqual([
      [['discovery.lan', true]],
      [['transports.ice', false], ['transports.relay', true]],
    ]);
  });

  it('pauses what can be paused', () => {
    expect(canPause({ peer_fingerprint: 'ab12' }, modules)).toBe(true);
    expect(canPause({ peer_fingerprint: 'mail://a' }, modules)).toBe(true);
    expect(canPause({ peer_fingerprint: 'fax://12' }, modules)).toBe(false);
    expect(canPause({ peer_fingerprint: 'gone://12' }, modules)).toBe(false);
  });
});
