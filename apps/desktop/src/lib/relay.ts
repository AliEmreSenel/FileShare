// Whether other people's transfers may go through this computer.
import { api } from './api';
import type { AppConfig } from './types';

/** Whose: nobody's (''), as its rules say. */
export const passesOn = (cfg: AppConfig) =>
  !cfg.relay || cfg.relay.serve === 'off' ? '' : String(cfg.relay.policy.access);

export async function passOn(cfg: AppConfig, access: string): Promise<AppConfig> {
  if (access) cfg = await api.setConfig('relay.policy', { ...cfg.relay!.policy, access });
  // Only once others get here.
  if (!access || !passesOn(cfg)) cfg = await api.setConfig('relay.serve', access ? 'auto' : 'off');
  return cfg;
}
