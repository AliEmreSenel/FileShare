// FileShare runs in one tab at a time: two would write to the same files.
// Which one it is, is decided here.

const NAME = 'fileshare';

/** A tab among those of this browser. */
export class Turns {
  /** When the user last asked for it in this tab. */
  mine = 0;
  /** The user asked for it in another tab since then. */
  asked = false;
  private heard = () => {};

  constructor(
    private others: Pick<BroadcastChannel, 'postMessage' | 'onmessage'>,
    private locks: Pick<LockManager, 'request' | 'query'>,
  ) {
    // A tab from before an update doesn't say when.
    others.onmessage = ({ data }) => {
      if ((data ?? Date.now()) <= this.mine) return;
      this.asked = true;
      this.heard();
    };
  }

  /** The user wants it in this tab, which waits. */
  async here() {
    const now = Date.now();
    this.mine = now;
    this.asked = false;
    // By the answer, this tab is in the queue: before whoever makes way for it.
    await this.locks.query();
    this.others.postMessage(now);
  }

  /** Until it's this tab's turn, `waits` if that's not at once. It lasts until
   * another tab asks for it and `leave` is done. Whether it waited. */
  async turn(waits: () => void, leave: () => Promise<unknown>): Promise<boolean> {
    const ask = (how: LockOptions) =>
      new Promise<boolean>((resolve) => {
        void this.locks.request(NAME, how, async (lock) => {
          // Turns come in the order of asking. Whoever is wanted is in the queue
          // already, so it's before this one next time.
          if (!lock || this.asked) {
            this.asked = false;
            return resolve(false);
          }
          resolve(true);
          await new Promise<void>((resolve) => (this.heard = resolve));
          this.heard = () => {};
          this.asked = false;
          await leave();
        });
      });
    if (await ask({ ifAvailable: true })) return false;
    let has = ask({});
    waits();
    while (!(await has)) has = ask({});
    return true;
  }
}
