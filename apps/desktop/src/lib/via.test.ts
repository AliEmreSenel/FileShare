import { describe, expect, it } from 'vitest';
import { canPause, peerLabel, transferVia } from './via';
import type { Plugin } from './types';

const mail: Plugin = {
  id: 'mail',
  name: 'E-mail',
  version: '1',
  description: '',
  homepage: null,
  built_in: false,
  pauses: true,
  view: {
    problem: null,
    note: null,
    people: [
      { to: 'mail://a', name: 'A', detail: '', online: true, contact: true, peers: ['fs1'], actions: [] },
    ],
    actions: [],
  },
};
const plugins = [mail, { ...mail, id: 'fax', name: 'Fax', pauses: false, view: { ...mail.view, people: [] } }];

describe('via', () => {
  it('names the way a transfer goes', () => {
    expect(transferVia({ peer: 'x', peer_fingerprint: 'mail://a' }, plugins)).toBe('E-mail');
    expect(transferVia({ peer: 'x', peer_fingerprint: 'mail://a' }, [])).toBe('mail');
    expect(transferVia({ peer: 'fs1', peer_fingerprint: 'ab12' }, plugins)).toBe('FileShare over E-mail');
    expect(transferVia({ peer: 'fs2', peer_fingerprint: 'cd34' }, plugins)).toBe('FileShare');
  });

  it('never shows an address as a name', () => {
    expect(peerLabel({ peer_name: null, peer_fingerprint: 'fax://12' }, plugins)).toBe('Fax device');
    expect(peerLabel({ peer_name: 'My Phone', peer_fingerprint: 'fax://12' }, plugins)).toBe('My Phone');
    expect(peerLabel({ peer_name: '', peer_fingerprint: 'AB12CD34' }, plugins)).toBe('Device AB12CD');
  });

  it('pauses what can be paused', () => {
    expect(canPause({ peer_fingerprint: 'ab12' }, plugins)).toBe(true);
    expect(canPause({ peer_fingerprint: 'mail://a' }, plugins)).toBe(true);
    expect(canPause({ peer_fingerprint: 'fax://12' }, plugins)).toBe(false);
    expect(canPause({ peer_fingerprint: 'gone://12' }, plugins)).toBe(false);
  });
});
