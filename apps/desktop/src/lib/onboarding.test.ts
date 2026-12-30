import { describe, expect, it } from 'vitest';
import { allSteps, ONBOARDED, ONBOARDED_KEY, onboardingSteps, serverState, SERVER_WAIT_MS } from './onboarding';
import type { RelayInfo } from './types';

function relay(over: Partial<RelayInfo>): RelayInfo {
  return {
    url: 'wss://fs.example.org',
    connected: false,
    configured: true,
    source: 'rendezvous',
    access: 'open',
    consecutive_failures: 0,
    quarantined: false,
    priority: 0,
    ...over,
  };
}

const computer = { web: false, mobile: false, notifications: true };
const phone = { web: false, mobile: true, notifications: true };

describe('onboardingSteps', () => {
  it('asks a computer everything', () => {
    expect(allSteps(computer)).toEqual(['welcome', 'files', 'computer', 'connection', 'notifications', 'people']);
  });

  it('asks phones and browsers only what they can choose', () => {
    expect(allSteps(phone)).toEqual(['welcome', 'connection', 'notifications', 'people']);
    expect(allSteps({ web: true, mobile: false, notifications: false })).toEqual(['welcome', 'people']);
  });

  it('asks everything once, and those who had it before what is new', () => {
    const asks = (done: string | null, contacts: number, env = computer) =>
      onboardingSteps({ getItem: (key) => (key === ONBOARDED_KEY ? done : null) }, { contacts, transfers: 0 }, env);
    expect(asks(null, 0)).toEqual(allSteps(computer));
    expect(asks(null, 2)).toEqual(['computer']);
    expect(asks('1', 0)).toEqual(['computer']);
    expect(asks('1', 0, phone)).toEqual([]);
    expect(asks(ONBOARDED, 0)).toEqual([]);
  });
});

describe('serverState', () => {
  it('is connected when any configured server is', () => {
    expect(serverState([relay({ connected: false }), relay({ url: 'wss://b', connected: true })], 0)).toBe('connected');
  });

  it('keeps checking, then gives up', () => {
    expect(serverState(null, 0)).toBe('checking');
    expect(serverState([relay({})], SERVER_WAIT_MS - 1)).toBe('checking');
    expect(serverState([relay({})], SERVER_WAIT_MS)).toBe('unreachable');
  });

  it('ignores relays that are not FileShare servers', () => {
    expect(serverState([relay({ source: 'use_relays', connected: true })], 0)).toBe('none');
    expect(serverState([], 0)).toBe('none');
  });
});
