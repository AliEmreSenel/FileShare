// Several rendezvous servers used as one, so a browser keeps working when
// its home server is down and can reach people who use another server.
//
// The pool has the interface FileshareClient expects from a single
// `Rendezvous`: records are published on every reachable server, lookups ask
// all of them, and a dial tries each server that can route to the peer,
// healthiest first. Pairing codes live on the first reachable server in the
// configured order (the page's own server unless the user changed it), since
// a code names a slot on one server.

import { Rendezvous } from "./rendezvous.js";

const RETRY_MIN_MS = 2_000;
const RETRY_MAX_MS = 60_000;

export class RendezvousPool {
  constructor(urls, identity, options = {}, create = (url, id, opts) => new Rendezvous(url, id, opts)) {
    const list = [...new Set((urls ?? []).map((u) => String(u).trim()).filter(Boolean))];
    if (list.length === 0) throw new Error("No rendezvous URL configured");
    this.disconnected = options.disconnected;
    this.members = list.map((url, order) => {
      const m = { url, order, ok: 0, failed: 0, retryMs: RETRY_MIN_MS, timer: null, rv: null };
      m.rv = create(url, identity, {
        ...options,
        disconnected: () => this.#lost(m),
      });
      return m;
    });
    this.closed = false;
  }

  /** Reachable members, healthiest first, then in configured order. */
  #ranked() {
    return this.members
      .filter((m) => m.rv.online)
      .sort((a, b) => score(b) - score(a) || a.order - b.order);
  }

  #primary() {
    return this.members.find((m) => m.rv.online) ?? null;
  }

  #lost(m) {
    m.failed += 1;
    this.#scheduleRetry(m);
    if (!this.online) this.disconnected?.();
  }

  #scheduleRetry(m) {
    if (this.closed || m.timer) return;
    m.timer = setTimeout(() => {
      m.timer = null;
      m.rv.connect().then(() => {
        m.ok += 1;
        m.failed = Math.max(0, m.failed - 1);
        m.retryMs = RETRY_MIN_MS;
        return m.rv.publish().catch(() => {});
      }).catch(() => {
        m.failed += 1;
        m.retryMs = Math.min(RETRY_MAX_MS, m.retryMs * 2);
        this.#scheduleRetry(m);
      });
    }, m.retryMs);
    m.timer.unref?.();
  }

  get online() {
    return this.members.some((m) => m.rv.online);
  }

  get limits() {
    return this.#primary()?.rv.limits ?? {};
  }

  get turn() {
    return this.members.flatMap((m) => (m.rv.online ? m.rv.turn ?? [] : []));
  }

  get addresses() {
    return [...new Set(this.members.flatMap((m) => (m.rv.online ? m.rv.addresses : [])))];
  }

  /** Per-server state for the UI. */
  get servers() {
    return this.members.map((m) => ({ url: m.url, online: m.rv.online, ok: m.ok, failed: m.failed }));
  }

  /** Resolves once any server is reachable; the others keep retrying. */
  async connect() {
    if (this.online) return;
    const attempts = this.members.map((m) =>
      m.rv.connect().then(() => {
        m.ok += 1;
        m.retryMs = RETRY_MIN_MS;
      }, (error) => {
        m.failed += 1;
        this.#scheduleRetry(m);
        throw error;
      }));
    try {
      await Promise.any(attempts);
    } catch {
      throw new Error("No rendezvous server is reachable");
    }
  }

  async publish() {
    const live = this.members.filter((m) => m.rv.online);
    const results = await Promise.allSettled(live.map((m) => m.rv.publish()));
    if (live.length > 0 && results.every((r) => r.status === "rejected")) throw results[0].reason;
  }

  async claim(previous) {
    const m = this.#primary();
    if (!m) throw new Error("No rendezvous server is reachable");
    return m.rv.claim(previous);
  }

  release(nameplate) {
    for (const m of this.members) if (m.rv.online) m.rv.release(nameplate);
  }

  async #ask(method, arg) {
    const live = this.#ranked();
    const results = await Promise.allSettled(live.map((m) => m.rv[method](arg)));
    const out = [];
    const seen = new Set();
    for (const r of results) {
      if (r.status !== "fulfilled") continue;
      for (const rec of r.value ?? []) {
        const key = `${rec.peer && Array.from(rec.peer).join(",")}|${(rec.addresses ?? []).join(" ")}`;
        if (!seen.has(key)) {
          seen.add(key);
          out.push(rec);
        }
      }
    }
    if (out.length === 0 && live.length > 0 && results.every((r) => r.status === "rejected")) {
      throw results[0].reason;
    }
    return out;
  }

  lookup(peer) {
    return this.#ask("lookup", peer);
  }

  lookupNameplate(nameplate) {
    return this.#ask("lookupNameplate", nameplate);
  }

  /** Which servers can carry a link to `peer`; `rtc`/`relay` as for one server. */
  routes(peer, addresses) {
    const via = [];
    for (const m of this.members) {
      const r = m.rv.routes(peer, addresses);
      if (r.rtc || r.relay) via.push({ m, r });
    }
    via.sort((a, b) => Number(b.m.rv.online) - Number(a.m.rv.online) || score(b.m) - score(a.m) || a.m.order - b.m.order);
    return { rtc: via.some((v) => v.r.rtc), relay: via.some((v) => v.r.relay), via };
  }

  /** Dial through each usable server in turn until one connects. */
  async dial(peer, routes) {
    const via = routes.via ?? this.routes(peer, []).via;
    let last = new Error("No compatible path through any rendezvous server");
    for (const { m, r } of via) {
      try {
        const stream = await m.rv.dial(peer, r);
        m.ok += 1;
        m.failed = Math.max(0, m.failed - 1);
        return stream;
      } catch (error) {
        m.failed += 1;
        last = error;
      }
    }
    throw last;
  }

  close() {
    this.closed = true;
    for (const m of this.members) {
      if (m.timer) clearTimeout(m.timer);
      m.timer = null;
      m.rv.close();
    }
  }
}

/** Recent successes count more than old failures. */
function score(m) {
  return m.ok - 2 * m.failed;
}
