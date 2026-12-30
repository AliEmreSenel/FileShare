// Whether other people's transfers may go through this computer.
import { api } from './api';
import type { AppConfig } from './types';

/** What it means for both. Who relays does see who sends to whom, and how much. */
export const PASS_ON_MEANS =
  "When they can't connect directly. It's all encrypted: you can't read anything of theirs, nor they of yours, so all data stays private. At most 2 MB/s, never on mobile data.";

/** Whose: nobody's (''), as its rules say. */
export const passesOn = (cfg: AppConfig) =>
  !cfg.relay || cfg.relay.serve === 'off' ? '' : String(cfg.relay.policy.access);

export async function passOn(cfg: AppConfig, access: string): Promise<AppConfig> {
  if (access) cfg = await api.setConfig('relay.policy', { ...cfg.relay!.policy, access });
  // Only once others get here.
  if (!access || !passesOn(cfg)) cfg = await api.setConfig('relay.serve', access ? 'auto' : 'off');
  return cfg;
}
