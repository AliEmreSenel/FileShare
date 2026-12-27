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

const button = (n: Node) => n instanceof Element && (n.matches('button') || !!n.querySelector('button'));

/** Buttons come, go and move when something is answered or arrives. What's
 * pressed right then, or with the second half of a double click, was meant for
 * what was there before. */
export function steady(node: HTMLElement) {
  let changed = performance.now();
  const watch = new MutationObserver((all) => {
    if (all.some((m) => [...m.addedNodes, ...m.removedNodes].some(button))) changed = performance.now();
  });
  watch.observe(node, { childList: true, subtree: true });
  const press = (e: MouseEvent) => {
    // The keyboard's are for what has the focus, wherever that is.
    if (e.detail === 0 || (e.detail === 1 && e.timeStamp - changed > 350)) return;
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
