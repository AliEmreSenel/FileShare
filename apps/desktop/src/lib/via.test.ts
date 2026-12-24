import { describe, expect, it } from 'vitest';
import { canPause, peerLabel, transferVia } from './via';
import type { Module } from './types';

const mail: Module = {
  id: 'mail',
  name: 'E-mail',
  version: '1',
  description: '',
  type: 'transfer',
  interface: 1,
  capabilities: ['send', 'pause'],
  needs: [],
  built_in: false,
  on: true,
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

  it('never shows an address as a name', () => {
    expect(peerLabel({ peer_name: null, peer_fingerprint: 'fax://12' }, modules)).toBe('Fax device');
    expect(peerLabel({ peer_name: 'My Phone', peer_fingerprint: 'fax://12' }, modules)).toBe('My Phone');
    expect(peerLabel({ peer_name: '', peer_fingerprint: 'AB12CD34' }, modules)).toBe('Device AB12CD');
  });

  it('pauses what can be paused', () => {
    expect(canPause({ peer_fingerprint: 'ab12' }, modules)).toBe(true);
    expect(canPause({ peer_fingerprint: 'mail://a' }, modules)).toBe(true);
    expect(canPause({ peer_fingerprint: 'fax://12' }, modules)).toBe(false);
    expect(canPause({ peer_fingerprint: 'gone://12' }, modules)).toBe(false);
  });
});
