// How the page behaves under one's fingers, whatever happens in it.
import { onDestroy } from 'svelte';

/** `how`, unless this is closed by then: what takes long may be done when
 * something else is open. */
export function whileOpen<A extends unknown[]>(how: (...a: A) => void): (...a: A) => void {
  let open = true;
  onDestroy(() => (open = false));
  return (...a) => {
    if (open) how(...a);
  };
}

type Place = { x: number; y: number; w: number; h: number };

/** Where each button was in the last `SETTLED` ms, and from when on. */
export class Places<B extends object> {
  private of = new Map<B, [number, Place][]>();

  /** These are there now. */
  look(now: number, all: Iterable<[B, Place]>) {
    const before = this.of;
    this.of = new Map();
    for (const [button, at] of all) {
      const its = before.get(button) ?? [];
      const last = its[its.length - 1]?.[1];
      const same = last && last.x === at.x && last.y === at.y && last.w === at.w && last.h === at.h;
      if (!same) its.push([now, at]);
      while (its.length > 1 && now - its[1][0] > SETTLED) its.shift();
      this.of.set(button, its);
    }
  }

  /** Whether it has been at that point for a while: what's pressed there is
   * what was meant. */
  has(now: number, button: B, x: number, y: number): boolean {
    const its = (this.of.get(button) ?? []).filter(([since]) => now - since > SETTLED);
    const at = its[its.length - 1]?.[1];
    return !!at && x >= at.x && x <= at.x + at.w && y >= at.y && y <= at.y + at.h;
  }
}
const SETTLED = 350;
const PRESSED = 'button, label, summary, a';

/** Buttons come, go and move when something is answered or arrives. What's
 * pressed right then, or with the second half of a double click, was meant for
 * what was there before. */
export function steady(node: HTMLElement) {
  const opened = performance.now();
  const places = new Places<Element>();
  // Without how far it's scrolled, and what slides in.
  const place = (button: HTMLElement): Place => {
    let [x, y] = [0, 0];
    for (let at: Element | null = button; at instanceof HTMLElement && at !== node; at = at.offsetParent) {
      x += at.offsetLeft;
      y += at.offsetTop;
    }
    return { x, y, w: button.offsetWidth, h: button.offsetHeight };
  };
  const look = () => {
    const all = [...node.querySelectorAll<HTMLElement>(PRESSED)];
    places.look(performance.now(), all.map((b) => [b, place(b)]));
  };
  look();
  const watch = new MutationObserver(look);
  watch.observe(node, { childList: true, subtree: true });
  const meant = (e: MouseEvent) => {
    const button = (e.target as Element).closest<HTMLElement>(PRESSED);
    if (!button || !node.contains(button)) return e.timeStamp - opened > SETTLED;
    const [now, seen] = [place(button), button.getBoundingClientRect()];
    return places.has(e.timeStamp, button, e.clientX - seen.left + now.x, e.clientY - seen.top + now.y);
  };
  const press = (e: MouseEvent) => {
    // The keyboard's are for what has the focus, wherever that is.
    if (e.detail === 0 || (e.detail === 1 && meant(e))) return;
    e.stopPropagation();
    e.preventDefault();
  };
  node.addEventListener('click', press, true);
  return {
    destroy() {
      watch.disconnect();
      node.removeEventListener('click', press, true);
    },
  };
}

/** What's in a field and what that was made from, now that it `is` something
 * else: what the user typed stays. */
export const follow = (typed: string, from: string, is: string): [string, string] => [typed === from ? is : typed, is];

/** Back, on phones and in browsers, closes what's open. `close` is called when
 * the user went back; the returned function says whether something is open. */
export function backCloses(close: () => void): { open(is: boolean): void; stop(): void } {
  let above = false;
  const step = () => !!history.state?.above;
  // From before the page was loaded again.
  if (step()) history.replaceState(null, '');
  const back = () => {
    // Or it's the way back from what was closed, and something else is open.
    if (!above || step()) return;
    above = false;
    close();
  };
  window.addEventListener('popstate', back);
  return {
    open(is) {
      if (is === above) return;
      above = is;
      if (is) history.pushState({ above }, '');
      else if (step()) history.back();
    },
    stop: () => window.removeEventListener('popstate', back),
  };
}
