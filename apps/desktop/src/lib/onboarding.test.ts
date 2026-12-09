import { describe, expect, it } from 'vitest';
import { ONBOARDED_KEY, onboardingSteps, serverState, SERVER_WAIT_MS, shouldOnboard } from './onboarding';
import type { RelayInfo } from './types';

function memory(initial: Record<string, string> = {}) {
  const data = { ...initial };
  return {
    data,
    getItem: (k: string) => data[k] ?? null,
    setItem: (k: string, v: string) => {
      data[k] = v;
    },
  };
}

function relay(over: Partial<RelayInfo>): RelayInfo {
  return {
    url: 'wss://fs.example.org',
    connected: false,
    configured: true,
    starred: false,
    source: 'rendezvous',
    access: 'open',
    groups: [],
    consecutive_failures: 0,
    quarantined: false,
    priority: 0,
    ...over,
  };
}

describe('shouldOnboard', () => {
  it('shows on a fresh install', () => {
    expect(shouldOnboard(memory(), { contacts: 0, transfers: 0 })).toBe(true);
  });

  it('never shows once done', () => {
    expect(shouldOnboard(memory({ [ONBOARDED_KEY]: '1' }), { contacts: 0, transfers: 0 })).toBe(false);
  });

  it('marks people who already use the app as done', () => {
    const s = memory();
    expect(shouldOnboard(s, { contacts: 2, transfers: 0 })).toBe(false);
    expect(s.data[ONBOARDED_KEY]).toBe('1');
    expect(shouldOnboard(s, { contacts: 0, transfers: 0 })).toBe(false);
    expect(shouldOnboard(memory(), { contacts: 0, transfers: 1 })).toBe(false);
  });
});

describe('onboardingSteps', () => {
  it('asks a computer everything', () => {
    expect(onboardingSteps({ web: false, mobile: false, blip: true, notifications: true })).toEqual([
      'welcome',
      'files',
      'connection',
      'blip',
      'notifications',
      'people',
    ]);
  });

  it('skips the download folder on phones and the connection check in browsers', () => {
    expect(onboardingSteps({ web: false, mobile: true, blip: false, notifications: true })).toEqual([
      'welcome',
      'connection',
      'notifications',
      'people',
    ]);
    expect(onboardingSteps({ web: true, mobile: false, blip: false, notifications: false })).toEqual([
      'welcome',
      'people',
    ]);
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
