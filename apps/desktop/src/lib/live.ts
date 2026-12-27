// What the page knows of the transfers. It's told in two ways, events and
// answers, and an answer can overtake events that are older, or be overtaken.
// Each says when it was so (`as_of`): what's shown never goes back. Where
// events were lost, all are asked for again.
import type { Hashing, SpeedSample, TransferSummary } from './types';

/** Do it again once it's done, if it was asked for meanwhile: what it finds
 * is then from after the last time it was asked for. */
export function again(once: () => Promise<void>): () => Promise<void> {
  let running: Promise<void> | null = null;
  let next: Promise<void> | null = null;
  const run = () => {
    running = once().finally(() => (running = null));
    return running;
  };
  return () => {
    if (!running) return run();
    const after = () => {
      next = null;
      return run();
    };
    return (next ??= running.then(after, after));
  };
}

/** Nothing has come for a while: then that's how fast it is. */
export function slowed(speeds: Record<string, SpeedSample>, now: number): Record<string, SpeedSample> {
  const stands = (s: SpeedSample) => s.bytesPerSec > 0 && now - s.lastAtMs > 5_000;
  if (!Object.values(speeds).some(stands)) return speeds;
  return Object.fromEntries(Object.entries(speeds).map(([id, s]) => [id, stands(s) ? { ...s, bytesPerSec: 0 } : s]));
}

export class Transfers {
  /** Newest last. */
  private is = new Map<string, TransferSummary>();
  private list: TransferSummary[] | null = [];
  /** When it was so, by the last event. If one is lost, all are asked for. */
  private told = new Map<string, number>();
  /** When each was taken off the list. One can come back, offered again. */
  private gone = new Map<string, number>();
  /** The latest time heard of. */
  private latest = 0;

  /** `ask`: for all of them. */
  constructor(private ask: () => Promise<TransferSummary[]>) {}

  /** Newest first. Another one after each change. */
  get all(): TransferSummary[] {
    return (this.list ??= [...this.is.values()].reverse());
  }

  get(id: string) {
    return this.is.get(id);
  }

  private set(t: TransferSummary) {
    this.is.set(t.id, t);
    this.list = null;
  }

  private heard(at: number) {
    this.latest = Math.max(this.latest, at);
  }

  /** An event. False if something later is known. */
  put(t: TransferSummary): boolean {
    this.tell(t.id, t.as_of);
    return this.take(t);
  }

  private take(t: TransferSummary): boolean {
    this.heard(t.as_of);
    const known = this.is.get(t.id);
    if (Math.max(this.gone.get(t.id) ?? -1, known?.as_of ?? -1) > t.as_of) return false;
    // All its files, as they were: better than the first of them.
    const more = t.short && known && known.files.length > t.files.length;
    this.set(more ? { ...t, files: known.files } : t);
    return true;
  }

  /** An answer about one. If it isn't shown, it may be gone by now. */
  renew(t: TransferSummary) {
    if (this.is.has(t.id)) this.take(t);
  }

  /** An event. */
  remove(id: string, at: number) {
    this.heard(at);
    this.tell(id, at);
    this.gone.set(id, Math.max(at, this.gone.get(id) ?? -1));
    const t = this.is.get(id);
    if (t && t.as_of <= at) this.drop(id);
  }

  private drop(id: string) {
    this.is.delete(id);
    this.list = null;
  }

  private tell(id: string, at: number) {
    this.told.set(id, Math.max(at, this.told.get(id) ?? -1));
  }

  progress(id: string, bytes_done: number, bytes_total: number) {
    const t = this.is.get(id);
    if (t?.status === 'Active') this.set({ ...t, bytes_done, bytes_total });
  }

  /** How far it is with reading its files, unless that's over by now. */
  hashing(id: string, now: Hashing) {
    const t = this.is.get(id);
    if (t?.preparing) this.set({ ...t, preparing: now });
    else if (t?.checking_progress) this.set({ ...t, checking_progress: now });
  }

  /** All that are there: what the answer lacks isn't, unless an event told of
   * it from after that was asked for. */
  load = again(async () => {
    const before = this.latest;
    const all = await this.ask();
    const there = new Set(all.map((t) => t.id));
    for (const id of [...this.is.keys()]) {
      if (!there.has(id) && !(this.told.get(id)! > before)) this.drop(id);
    }
    for (const t of [...all].sort((a, b) => a.created_at - b.created_at)) this.put(t);
  });

  /** FileShare was started anew, and counts from the beginning. */
  restart() {
    this.latest = 0;
    this.gone.clear();
    this.told.clear();
    for (const t of [...this.is.values()]) this.set({ ...t, as_of: -1 });
  }
}
