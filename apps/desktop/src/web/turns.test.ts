// @ts-nocheck: there are no types for Node here, only for the page.
import { expect, test } from 'vitest';
import { Turns } from './turns';

// Every order in which up to `TABS` tabs are opened, wanted ("Use it here") and
// closed, and in which they and the browser hear of it, with the real `Turns`.
// Only one ever runs. Once all is heard, one does, and it's the one that was
// wanted last.
const TABS = Number(process.env.TABS ?? 3);
const WISHES = Number(process.env.WISHES ?? 2);

/** The browser: who asked for the lock, in order. The first can have it. */
class World {
  queue: { tab: Tab; use: (lock: object | null) => unknown; has: boolean }[] = [];
  /** What tabs said and others didn't hear yet. */
  said: { from: Tab; to: Tab; when: number }[] = [];
  tabs: Tab[] = [];
  wished: Tab[] = [];

  release(tab: Tab) {
    this.queue = this.queue.filter((asked) => asked.tab !== tab || !asked.has);
  }

  /** What can happen next, and whether it's the user who does it. */
  next(): { what: string; user: boolean; happen: () => unknown }[] {
    const open = this.tabs.filter((tab) => tab.open);
    const can: ReturnType<World['next']> = [];
    const first = this.queue[0];
    if (first && !first.has) {
      const happen = () => ((first.has = true), first.use({}));
      can.push({ what: `give ${first.tab.name}`, user: false, happen });
    }
    for (const tab of open) {
      const { name } = tab;
      if (tab.pipe.length > 0) can.push({ what: `browser hears ${name}`, user: false, happen: () => tab.pipe.shift()!() });
      if (tab.is === 'leaves') can.push({ what: `${name} stops`, user: false, happen: () => tab.stopped() });
      for (const from of this.tabs) {
        const message = this.said.find((m) => m.to === tab && m.from === from);
        if (!message) continue;
        const happen = () => {
          this.said = this.said.filter((m) => m !== message);
          tab.others.onmessage!({ data: message.when });
        };
        can.push({ what: `${name} hears ${from.name}`, user: false, happen });
      }
      if (tab.is === 'waits' && this.wished.length < WISHES) {
        can.push({ what: `use it in ${name}`, user: true, happen: () => (this.wished.push(tab), tab.turns.here()) });
      }
      const close = () => {
        tab.open = false;
        this.queue = this.queue.filter((asked) => asked.tab !== tab);
        this.said = this.said.filter((m) => m.to !== tab);
      };
      can.push({ what: `close ${name}`, user: true, happen: close });
    }
    if (this.tabs.length < TABS) can.push({ what: 'open', user: true, happen: () => this.tabs.push(new Tab(this)) });
    return can;
  }

  /** All that decides what happens from here on. */
  toString() {
    // Only which was earlier matters.
    const times = [...new Set([...this.tabs.map((t) => t.turns.mine), ...this.said.map((m) => m.when)])].sort((a, b) => a - b);
    return JSON.stringify([
      this.tabs.map((t) => t.open && [t.is, t.turns.asked, times.indexOf(t.turns.mine), t.pipe.map(String)]),
      this.queue.map((asked) => [asked.tab.name, asked.has]),
      this.said.map((m) => [m.from.name, m.to.name, times.indexOf(m.when)]).sort(),
      this.wished.map((t) => t.name),
    ]);
  }
}

let clock = 1;
Date.now = () => clock++;

class Tab {
  open = true;
  is: 'asks' | 'waits' | 'runs' | 'leaves' = 'asks';
  readonly name: string;
  /** What it asked the browser, in order. */
  pipe: (() => void)[] = [];
  stopped = () => {};
  others = {
    postMessage: (when: number) =>
      this.world.tabs.forEach((to) => to !== this && to.open && this.world.said.push({ from: this, to, when })),
    onmessage: null as ((e: { data: number }) => void) | null,
  };
  turns: Turns;

  constructor(private world: World) {
    this.name = 'ABCDEF'[world.tabs.length];
    const query = () => new Promise<void>((resolve) => void this.pipe.push(resolve));
    const request = (_: string, how: LockOptions, use: (lock: object | null) => Promise<void>) => {
      const asked = { tab: this, has: false, use: (lock: object | null) => use(lock).then(() => lock && world.release(this)) };
      this.pipe.push(() => {
        if (how.ifAvailable && world.queue.length > 0) return void asked.use(null);
        world.queue.push(asked);
        if (!how.ifAvailable) return;
        asked.has = true;
        void asked.use({});
      });
    };
    this.turns = new Turns(this.others as never, { request, query } as never);
    void this.ask();
  }

  async ask() {
    this.is = 'asks';
    await this.turns.turn(
      () => (this.is = 'waits'),
      async () => {
        this.is = 'leaves';
        await new Promise<void>((resolve) => (this.stopped = resolve));
        setImmediate(() => this.ask());
      },
    );
    this.is = 'runs';
  }
}

const settle = async () => {
  for (let i = 0; i < 2; i++) await new Promise((resolve) => setImmediate(resolve));
};

test('whichever way tabs are used, one has FileShare: the one it was wanted in', async () => {
  const seen = new Map<string, string[]>([[new World().toString(), []]]);
  /** Where it goes without the user. */
  const goes = new Map<string, string[]>();
  let atRest = 0;
  for (const [state, way] of seen) {
    const from = async () => {
      const world = new World();
      for (const what of way) {
        world.next().find((n) => n.what === what)!.happen();
        await settle();
      }
      return world;
    };
    let world = await from();
    const can = world.next();
    const open = world.tabs.filter((t) => t.open);
    const have = open.filter((t) => t.is === 'runs' || t.is === 'leaves');
    expect(have.length, way.join(', ')).toBeLessThanOrEqual(1);
    if (open.length > 0 && can.every((n) => n.user)) {
      atRest++;
      expect(have.map((t) => t.is), way.join(', ')).toEqual(['runs']);
      const wanted = world.wished.at(-1);
      if (wanted?.open) expect(have[0].name, way.join(', ')).toBe(wanted.name);
    }
    goes.set(state, []);
    for (const { what, user } of can) {
      world = await from();
      world.next().find((n) => n.what === what)!.happen();
      await settle();
      const to = world.toString();
      if (!seen.has(to)) seen.set(to, [...way, what]);
      if (!user) goes.get(state)!.push(to);
    }
  }
  // It always comes to rest: it doesn't go in circles.
  const ends = new Map<string, boolean>();
  const rest = (state: string): boolean => {
    if (!ends.has(state)) {
      ends.set(state, false);
      ends.set(state, goes.get(state)!.every(rest));
    }
    return ends.get(state)!;
  };
  expect([...seen.keys()].filter((state) => !rest(state))).toEqual([]);
  console.log(`${seen.size} states, ${atRest} at rest`);
  expect(atRest).toBeGreaterThan(10);
}, 600_000);
