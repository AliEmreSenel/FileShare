import type { TransferSummary, Version, Wait } from './types';
import { isForeign } from './via';

/** Last component of a path, for showing files by name. */
export function baseName(path: string): string {
  const trimmed = path.replace(/[\\/]+$/, '');
  const i = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  const name = i >= 0 ? trimmed.slice(i + 1) : trimmed;
  // Phones hand out URLs, in which `%20` is a space. In a name it's what it
  // is: decoded, `%E2%80%AE` in one from someone else would turn it around.
  if (!/^[a-z]{2,}:\/\//i.test(path)) return name;
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const decimals = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(decimals)} ${units[idx]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec < 1) return '—';
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatEta(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return '—';
  const s = Math.ceil(seconds);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return `${m}m ${remS}s`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h}h ${remM}m`;
}

export function splitSasWords(sas: string): string[] {
  return (sas || '')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

/** What went wrong, without the words that are for whoever wrote the program. */
export const plain = (why: string) =>
  why.replace(/^Error: /, '').replace(/\b(malformed message|protocol violation|invalid params|not found|json error): /gi, '');

export function transportName(transport: string): string {
  return transport === 'ble' ? 'Bluetooth' : transport.toUpperCase();
}

export interface StatusInfo {
  label: string;
  tone: 'accent' | 'success' | 'warning' | 'danger' | 'neutral';
  isTerminal: boolean;
  isPaused: boolean;
  reason?: string;
}

/** `n` files, or the one. */
export const files = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'file' : 'files'}`;

/** `Photos (12 files)`, or the name of the only file. */
export function describeFiles(t: TransferSummary): string {
  const count = files(t.counts.files);
  const roots = [...new Set(t.files.map((f) => f.path.split(/[\\/]/)[0]))];
  if (roots.length > 1) return t.counts.files > t.files.length ? count : `${apart(roots[0])} and ${roots.length - 1} more`;
  const first = roots[0] ? apart(roots[0]) : 'files';
  return t.counts.files <= 1 ? first : `${first} (${count})`;
}

/** A name as a piece of its own: one that's written from right to left would
 * take the numbers beside it along. */
export const apart = (name: string) => (/^[ -~]*$/.test(name) ? name : `\u2068${name}\u2069`);

/** In the middle of a line. Names stay as they are, also at the start. */
export const inLine = (label: string, name?: string | null) =>
  name && label.startsWith(apart(name)) ? label : label.charAt(0).toLowerCase() + label.slice(1);

/** They aren't connected at the moment, though something is going. */
export const OFFLINE = 'Not connected';

/** What to call whoever is on the other end, in the middle of a line. */
const them = (t: TransferSummary) => (t.peer_name ? apart(t.peer_name) : 'the other side');
const atStart = (name: string) => name.replace(/^the/, 'The');

export const versionText = (theirs: Version) =>
  theirs === 'older'
    ? "They have an older version of FileShare. Files can only be sent once it's updated there."
    : "They have a newer version of FileShare. Files can only be sent once it's updated here.";

/** Why it waits, and what that takes. */
export function waiting(w: Wait, t: TransferSummary): Pick<StatusInfo, 'label' | 'tone' | 'reason'> {
  const say = (mine: string, theirs: string) => (w.mine ? mine : `${atStart(them(t))} ${theirs}`);
  switch (w.reason) {
    case 'paused':
      // A module that couldn't reach them says why it stopped trying.
      if (w.mine) return { label: 'Paused', tone: 'warning', ...(t.refused && { reason: plain(t.refused) }) };
      return { label: `Paused by ${them(t)}`, tone: 'warning', reason: 'It goes on when they resume it.' };
    case 'metered': {
      const reason = say("You're on", 'is on');
      const theirs = 'It goes on with Wi-Fi, or if they choose to use mobile data.';
      return { label: say('Waiting for Wi-Fi', 'is waiting for Wi-Fi'), tone: 'warning', reason: `${reason} mobile data or another metered network.${w.mine ? '' : ` ${theirs}`}` };
    }
  }
  const label = {
    place: say("Can't be saved right now", "can't save it right now"),
    full: say('Not enough space', "doesn't have enough space"),
    module: say('Needs a module', 'needs a module'),
    files: w.mine === (t.role === 'Sender') ? say("Can't read some files", "can't read some files") : say('Some files are missing', 'is missing some files'),
    changed: say('Changed since you sent it', "can't read some files"),
  }[w.reason];
  return { label, tone: 'danger', reason: plain(w.text) };
}

/** Status of a transfer, including why it isn't moving when it isn't. */
export function transferStatus(t: TransferSummary): StatusInfo {
  const { status, waits = [] } = t;
  const over = (label: string, tone: StatusInfo['tone'], reason?: string): StatusInfo => ({
    label, tone, isTerminal: true, isPaused: false, ...(reason && { reason: plain(reason) }),
  });
  const goes = (label: string, tone: StatusInfo['tone'], reason?: string): StatusInfo => ({
    label, tone, isTerminal: false, isPaused: false, ...(reason && { reason }),
  });
  switch (status.state) {
    case 'completed':
      return over('Completed', 'success');
    case 'rejected':
      return t.role === 'Sender' ? over(`Declined by ${them(t)}`, 'danger', status.reason) : over('Declined', 'neutral');
    case 'cancelled':
      if (status.reason) return over('Stopped', 'danger', status.reason);
      return over(status.by_local ? 'Cancelled' : `Cancelled by ${them(t)}`, 'neutral');
    case 'awaiting_decision':
      return goes('Waiting for your answer', 'warning');
  }
  if (waits.length > 0) return { isTerminal: false, isPaused: true, ...waiting(waits[0], t) };
  if (t.listing) return goes('Preparing', 'accent', lookingText(t));
  if (t.version) return goes('Needs an update', 'warning', versionText(t.version));
  const alone = t.paths.length === 0 && !t.shared?.here && !isForeign(t);
  if (alone && t.refused) return goes(OFFLINE, 'danger', plain(t.refused));
  if (status.state === 'offered') return goes('Waiting for an answer', 'accent');
  if (alone) {
    return goes(OFFLINE, 'warning', 'Not connected right now. It goes on by itself.');
  }
  return goes('Active', 'accent');
}

/** It isn't known yet how much there is to send. */
export function lookingText({ listing, bytes_total }: TransferSummary): string {
  return listing?.files ? `Looking for the files: ${listing.files.toLocaleString()} so far, ${formatBytes(bytes_total)}` : 'Looking for the files';
}

/** How much of it is done. */
export function donePct(t: TransferSummary): number {
  if (t.status.state === 'completed') return 100;
  return t.bytes_total > 0 ? Math.min(100, (t.bytes_done / t.bytes_total) * 100) : 0;
}

/** Bytes per second as "1.5 MB/s", or "No limit". */
export function formatLimit(bps: number | null | undefined): string {
  return bps ? `${formatBytes(bps)}/s` : 'No limit';
}

/** Speed limit choices offered in menus, bytes per second. */
export const LIMIT_PRESETS = [100, 250, 500, 1024, 2048, 5120, 10_240, 25_600].map((kb) => kb * 1024);
