import { describe, expect, it } from 'vitest';
import { linkedOf, peerLabel, personVia, transferVia } from './via';
import type { BlipPerson } from './types';

const person = (fileshare_peers: string[]): BlipPerson => ({
  user_id: 'a',
  name: 'A',
  online: true,
  devices: ['Desk'],
  saved: false,
  blip_contact: true,
  fileshare_peers,
});

describe('via', () => {
  it('names the network a transfer uses', () => {
    const linked = linkedOf([person(['fs1'])]);
    expect(transferVia({ peer: 'x', peer_fingerprint: 'blip://a/dev' }, linked)).toBe('Blip');
    expect(transferVia({ peer: 'fs1', peer_fingerprint: 'ab12' }, linked)).toBe('FileShare over Blip');
    expect(transferVia({ peer: 'fs2', peer_fingerprint: 'cd34' }, linked)).toBe('FileShare');
    expect(transferVia({ peer: 'bt', peer_fingerprint: 'bluetooth://AA:BB:CC:DD:EE:FF' }, linked)).toBe('Bluetooth');
    const mail = { peer: 'p', peer_fingerprint: 'mail://me@example.org' };
    expect(transferVia(mail, linked, { mail: 'E-mail' })).toBe('E-mail');
    expect(transferVia(mail, linked)).toBe('mail');
  });

  it('never shows a Blip address as a name', () => {
    expect(peerLabel({ peer_name: null, peer_fingerprint: 'blip://u/d' })).toBe('Blip device');
    expect(peerLabel({ peer_name: 'My Phone', peer_fingerprint: 'blip://u/d' })).toBe('My Phone');
    expect(peerLabel({ peer_name: '', peer_fingerprint: 'AB12CD34' })).toBe('Device AB12CD');
    expect(peerLabel({ peer_name: null, peer_fingerprint: 'bluetooth://AA:BB:CC:DD:EE:FF' })).toBe('Bluetooth device');
  });

  it('names the network a Blip person is reached by', () => {
    expect(personVia(person([]))).toBe('Blip');
    expect(personVia(person(['fs1']))).toBe('FileShare over Blip');
  });
});
