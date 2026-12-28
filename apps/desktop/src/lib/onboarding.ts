import type { RelayInfo } from './types';

/** How much of the first-run setup was finished or skipped: which version of it. */
export const ONBOARDED_KEY = 'fileshare.onboarded';
export const ONBOARDED = '2';

export type Step = 'welcome' | 'files' | 'computer' | 'connection' | 'notifications' | 'people';

interface Env {
  web: boolean;
  mobile: boolean;
  notifications: boolean;
}

/**
 * What to show when the app opens: everything on a fresh install, which has
 * nothing recorded yet and no contacts or transfers. Whoever already uses the
 * app is only asked what's new since then.
 */
export function onboardingSteps(
  storage: Pick<Storage, 'getItem'>,
  used: { contacts: number; transfers: number },
  env: Env,
): Step[] {
  const done = storage.getItem(ONBOARDED_KEY);
  if (done === ONBOARDED) return [];
  const isNew = !done && used.contacts === 0 && used.transfers === 0;
  return isNew ? allSteps(env) : allSteps(env).filter((s) => s === 'computer');
}

export function allSteps(env: Env): Step[] {
  const steps: Step[] = ['welcome'];
  // Phones save where the system says; the browser saves to its downloads.
  // Neither runs all day.
  if (!env.web && !env.mobile) steps.push('files', 'computer');
  if (!env.web) steps.push('connection');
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
