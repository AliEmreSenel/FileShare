import type { RelayInfo } from './types';

/** Set once the first-run setup is finished or skipped. */
export const ONBOARDED_KEY = 'fileshare.onboarded';

/**
 * Show the first-run setup on a fresh install only: nothing recorded yet,
 * and no contacts or transfers. Anyone who already uses the app is marked
 * done, so an update never shows it to them.
 */
export function shouldOnboard(
  storage: Pick<Storage, 'getItem' | 'setItem'>,
  used: { contacts: number; transfers: number }
): boolean {
  if (storage.getItem(ONBOARDED_KEY)) return false;
  if (used.contacts > 0 || used.transfers > 0) {
    storage.setItem(ONBOARDED_KEY, '1');
    return false;
  }
  return true;
}

export type Step = 'welcome' | 'files' | 'connection' | 'blip' | 'notifications' | 'people';

export function onboardingSteps(env: {
  web: boolean;
  mobile: boolean;
  blip: boolean;
  notifications: boolean;
}): Step[] {
  const steps: Step[] = ['welcome'];
  // Phones save where the system says; the browser saves to its downloads.
  if (!env.web && !env.mobile) steps.push('files');
  if (!env.web) steps.push('connection');
  if (env.blip) steps.push('blip');
  if (env.notifications) steps.push('notifications');
  steps.push('people');
  return steps;
}

export type ServerState = 'checking' | 'connected' | 'unreachable' | 'none';

/** How long to wait for a FileShare server before saying it can't be reached. */
export const SERVER_WAIT_MS = 15_000;

/** Whether one of the configured FileShare servers is connected. */
export function serverState(relays: RelayInfo[] | null, waitedMs: number): ServerState {
  const servers = (relays ?? []).filter((r) => r.configured && r.source === 'rendezvous');
  if (relays && servers.length === 0) return 'none';
  if (servers.some((r) => r.connected)) return 'connected';
  return waitedMs >= SERVER_WAIT_MS ? 'unreachable' : 'checking';
}
