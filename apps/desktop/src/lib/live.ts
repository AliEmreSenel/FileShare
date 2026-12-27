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
