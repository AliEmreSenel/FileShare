import type { Hashing, LinkInfo, TransferStatus, TransferSummary } from './types';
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

export type FileCategory =
  | 'image'
  | 'video'
  | 'audio'
  | 'archive'
  | 'code'
  | 'pdf'
  | 'document'
  | 'file';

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

export function hashPrefix(rootHex: string, length = 12): string {
  const clean = (rootHex || '').trim();
  if (!clean) return '—';
  if (clean.length <= length) return clean;
  return `${clean.slice(0, length)}…`;
}

export function splitSasWords(sas: string): string[] {
  return (sas || '')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

export function initialsFor(name: string | null | undefined, fallbackId?: string): string {
  const cleaned = (name || '').trim();
  if (cleaned) {
    const parts = cleaned.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) {
      return (parts[0][0] + parts[1][0]).toUpperCase();
    }
    return cleaned.slice(0, 2).toUpperCase();
  }
  const id = (fallbackId || '').trim();
  if (id.length >= 2) return id.slice(0, 2).toUpperCase();
  return 'FS';
}

export function shortPeerId(peerId: string): string {
  const s = (peerId || '').trim();
  if (s.length <= 14) return s;
  return `${s.slice(0, 8)}…${s.slice(-4)}`;
}

export function classifyFileType(path: string, mime?: string | null): FileCategory {
  const lowerMime = (mime || '').toLowerCase();
  if (lowerMime.startsWith('image/')) return 'image';
  if (lowerMime.startsWith('video/')) return 'video';
  if (lowerMime.startsWith('audio/')) return 'audio';
  if (lowerMime === 'application/pdf') return 'pdf';

  const filename = path.split('/').pop() || path;
  const dot = filename.lastIndexOf('.');
  const ext = dot >= 0 ? filename.slice(dot + 1).toLowerCase() : '';

  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'avif', 'heic', 'bmp', 'ico'].includes(ext)) {
    return 'image';
  }
  if (['mp4', 'mov', 'mkv', 'webm', 'avi', 'm4v'].includes(ext)) {
    return 'video';
  }
  if (['mp3', 'wav', 'flac', 'ogg', 'm4a', 'aac', 'opus'].includes(ext)) {
    return 'audio';
  }
  if (['zip', 'tar', 'gz', 'bz2', 'xz', 'zst', '7z', 'rar', 'dmg', 'iso'].includes(ext)) {
    return 'archive';
  }
  if (ext === 'pdf') return 'pdf';
  if (
    [
      'rs', 'ts', 'tsx', 'js', 'jsx', 'svelte', 'py', 'go', 'c', 'h', 'cpp', 'java',
      'swift', 'kt', 'json', 'toml', 'yaml', 'yml', 'html', 'css', 'sh', 'sql',
    ].includes(ext)
  ) {
    return 'code';
  }
  if (['txt', 'md', 'rtf', 'doc', 'docx', 'odt', 'csv', 'xls', 'xlsx', 'ppt', 'pptx'].includes(ext)) {
    return 'document';
  }
  return 'file';
}

export interface PathBadge {
  kind: 'direct' | 'relayed' | 'multipath' | 'pending';
  label: string;
  detail: string;
}

/** What went wrong, without the words that are for whoever wrote the program. */
export const plain = (why: string) =>
  why.replace(/^Error: /, '').replace(/\b(malformed message|protocol violation|invalid params|not found|json error): /gi, '');

export function transportName(transport: string): string {
  return transport === 'ble' ? 'Bluetooth' : transport.toUpperCase();
}

export function summarizeTransferPaths(paths: LinkInfo[]): PathBadge {
  if (!paths || paths.length === 0) {
    return { kind: 'pending', label: 'Connecting', detail: 'No active transport link yet' };
  }
  const hasRelayed = paths.some((p) => p.relayed);
  const transports = Array.from(new Set(paths.map((p) => transportName(p.transport))));

  if (paths.length > 1) {
    const each = transports.map((t) => {
      const n = paths.filter((p) => transportName(p.transport) === t).length;
      return n > 1 ? `${n} × ${t}` : t;
    });
    return {
      kind: 'multipath',
      label: `Multipath · ${each.join(' + ')}`,
      detail: 'Several paths at once, each taking what it can carry',
    };
  }
  if (hasRelayed) {
    return {
      kind: 'relayed',
      label: `Relayed · ${transports.join(', ')}`,
      detail: 'Encrypted bytes routed through a relay (relay cannot decrypt)',
    };
  }
  return {
    kind: 'direct',
    label: `Direct · ${transports.join(', ')}`,
    detail: 'Peer-to-peer direct connection',
  };
}

export interface StatusInfo {
  label: string;
  tone: 'accent' | 'success' | 'warning' | 'danger' | 'neutral';
  isTerminal: boolean;
  isPaused: boolean;
  reason?: string;
}

export function getStatusInfo(
  status: TransferStatus,
  pausedLocal: boolean,
  pausedRemote: boolean
): StatusInfo {
  if (status === 'Completed') {
    return { label: 'Completed', tone: 'success', isTerminal: true, isPaused: false };
  }
  if (typeof status === 'object' && 'Rejected' in status) {
    return {
      label: 'Rejected',
      tone: 'danger',
      isTerminal: true,
      isPaused: false,
      reason: status.Rejected.reason && plain(status.Rejected.reason),
    };
  }
  if (typeof status === 'object' && 'Cancelled' in status) {
    return {
      label: status.Cancelled.by_local ? 'Cancelled' : 'Cancelled by peer',
      tone: 'neutral',
      isTerminal: true,
      isPaused: false,
      reason: status.Cancelled.reason && plain(status.Cancelled.reason),
    };
  }
  if (typeof status === 'object' && 'Failed' in status) {
    return {
      label: 'Failed',
      tone: 'danger',
      isTerminal: true,
      isPaused: false,
      reason: plain(status.Failed.reason),
    };
  }
  if (status === 'AwaitingDecision') {
    return { label: 'Needs approval', tone: 'warning', isTerminal: false, isPaused: false };
  }
  if (status === 'Offered' && !pausedLocal) {
    return { label: 'Waiting for peer', tone: 'accent', isTerminal: false, isPaused: false };
  }
  if (pausedLocal && pausedRemote) {
    return { label: 'Paused (both)', tone: 'warning', isTerminal: false, isPaused: true };
  }
  if (pausedLocal) {
    return { label: 'Paused', tone: 'warning', isTerminal: false, isPaused: true };
  }
  if (pausedRemote) {
    return { label: 'Paused by peer', tone: 'warning', isTerminal: false, isPaused: true };
  }
  return { label: 'Active', tone: 'accent', isTerminal: false, isPaused: false };
}

export function fileCount(t: TransferSummary): number {
  return t.parts?.files ?? t.short?.files ?? t.files.length;
}

/** How many of its files couldn't be sent. */
export function missingCount(t: TransferSummary): number {
  if (t.parts) return t.parts.failed + t.parts.gone;
  return t.short?.failed ?? t.files.filter((f) => f.failed).length;
}

/** `Photos (12 files)`, or the name of the only file. */
export function describeFiles(t: TransferSummary): string {
  const count = `${fileCount(t).toLocaleString()} files`;
  const roots = [...new Set(t.files.map((f) => f.path.split(/[\\/]/)[0]))];
  if (roots.length > 1) return t.parts || t.short ? count : `${apart(roots[0])} and ${roots.length - 1} more`;
  const first = roots[0] ? apart(roots[0]) : 'files';
  return fileCount(t) <= 1 ? first : `${first} (${count})`;
}

/** A name as a piece of its own: one that's written from right to left would
 * take the numbers beside it along. */
export const apart = (name: string) => (/^[ -~]*$/.test(name) ? name : `\u2068${name}\u2069`);

/** In the middle of a line. Names stay as they are. */
export const inLine = (label: string) => label.charAt(0).toLowerCase() + label.slice(1);

/** They aren't connected at the moment, though something is going. */
export const OFFLINE = 'Not connected';

/** Status of a transfer, including why it isn't moving when it isn't. */
export function transferStatus(t: TransferSummary): StatusInfo {
  const base = getStatusInfo(t.status, t.paused_local, t.paused_remote);
  if (base.isTerminal) return base;
  if (t.preparing && !t.paused_local) {
    return {
      label: 'Preparing',
      tone: 'accent',
      isTerminal: false,
      isPaused: false,
      reason: `Reading and hashing the files before offering them: ${hashingText(t.preparing)}`,
    };
  }
  if (t.paused_reason) {
    return { label: 'Paused', tone: 'danger', isTerminal: false, isPaused: true, reason: t.paused_reason };
  }
  if (t.waiting_for_unmetered && !t.paused_local) {
    return {
      label: 'Waiting for Wi-Fi',
      tone: 'warning',
      isTerminal: false,
      isPaused: true,
      reason: 'You are on mobile data or a metered network',
    };
  }
  if (t.paused_remote && !t.paused_local && t.remote_pause) {
    const who = t.peer_name ? apart(t.peer_name) : 'The other device';
    const whom = t.peer_name ? apart(t.peer_name) : 'the other device';
    const why = {
      user: { label: `Paused by ${whom}`, reason: `${who} paused this transfer. It continues when they resume it.` },
      metered: {
        label: `${who} is waiting for Wi-Fi`,
        reason: `${who} is on mobile data or a metered network. It continues on Wi-Fi, or if they choose to use mobile data.`,
      },
      cant_save:
        t.role === 'Receiver'
          ? {
              label: `${who} can't send files`,
              reason: `${who} can't read some of the files right now (for example, a drive isn't connected). It continues once that's over, or if they go on without those.`,
            }
          : {
              label: `${who} can't save files`,
              reason: `${who} can't save the files right now (for example, their storage is full). It continues once they fix it and resume.`,
            },
      failed: {
        label: `Failed on ${whom}`,
        reason: `It failed on ${whom}'s side. It continues if they retry it there.`,
      },
    }[t.remote_pause];
    const danger = t.remote_pause === 'cant_save' || t.remote_pause === 'failed';
    return { ...base, tone: danger ? 'danger' : 'warning', ...why };
  }
  if (t.status === 'Active' && !base.isPaused && !t.checking && t.paths.length === 0 && !t.shared?.here && !isForeign(t)) {
    return { ...base, label: OFFLINE, tone: 'warning', reason: 'Not connected right now. It goes on by itself.' };
  }
  if (t.checking && !base.isPaused) {
    const p = t.checking_progress;
    return {
      ...base,
      label: 'Checking saved data',
      reason: p ? `Checking what was received before the restart: ${hashingText(p)}` : base.reason,
    };
  }
  return base;
}

/** Share of hashing done, 0..100. Nothing, while it isn't known yet what there is. */
export function hashingPct(h: Hashing): number {
  if (h.bytes_total > 0) return Math.min(100, (h.bytes_done / h.bytes_total) * 100);
  return h.files_total > 0 && h.files_done >= h.files_total ? 100 : 0;
}

/** How far it is with reading files: before sending them, or to check what's
 * there after a restart. */
export const hashingOf = (t: TransferSummary) => t.preparing ?? (t.checking ? t.checking_progress : null) ?? null;

/** How much of what it's at is done. */
export function donePct(t: TransferSummary): number {
  const hashing = hashingOf(t);
  if (hashing) return hashingPct(hashing);
  return t.bytes_total > 0 ? Math.min(100, (t.bytes_done / t.bytes_total) * 100) : 0;
}

/** "42% of 1.2 GB · file 2 of 5: name" */
export function hashingText(h: Hashing): string {
  if (!h.bytes_total && !hashingPct(h)) return 'looking for the files';
  let s = `${Math.floor(hashingPct(h))}% of ${formatBytes(h.bytes_total)}`;
  if (h.files_total > 1) s += ` · file ${Math.min(h.files_done + 1, h.files_total)} of ${h.files_total}`;
  if (h.current) s += `: ${h.current}`;
  return s;
}

/** Bytes per second as "1.5 MB/s", or "No limit". */
export function formatLimit(bps: number | null | undefined): string {
  return bps ? `${formatBytes(bps)}/s` : 'No limit';
}

/** Speed limit choices offered in menus, bytes per second. */
export const LIMIT_PRESETS = [100_000, 250_000, 500_000, 1_000_000, 2_000_000, 5_000_000, 10_000_000, 25_000_000];

export function computeEtaSeconds(
  bytesDone: number,
  bytesTotal: number,
  bytesPerSec: number
): number | null {
  const remaining = Math.max(0, bytesTotal - bytesDone);
  if (remaining === 0) return 0;
  if (!Number.isFinite(bytesPerSec) || bytesPerSec < 1) return null;
  return Math.ceil(remaining / bytesPerSec);
}
