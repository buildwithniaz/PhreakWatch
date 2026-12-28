// "Come back in 60 seconds and look again", measured in packet time, not on the wall clock.
// That way a recorded capture gives the same result as live traffic.

export class Timers {
  #queues = new Map(); // delay -> entries in order of time

  constructor(limit = 200000) {
    this.limit = limit; // per delay. In a flood the oldest entries are dropped
  }

  after(now, delay, action) {
    if (!this.#queues.has(delay)) this.#queues.set(delay, { items: [], head: 0 });
    const queue = this.#queues.get(delay);
    queue.items.push({ due: now + delay, action });
    if (queue.items.length - queue.head > this.limit) queue.items[queue.head++] = undefined;
  }

  /** Run everything that is due. */
  run(now) {
    for (const queue of this.#queues.values()) {
      while (queue.head < queue.items.length && queue.items[queue.head].due <= now) {
        const { due, action } = queue.items[queue.head];
        queue.items[queue.head++] = undefined;
        action(due);
      }
      if (queue.head > 1000 && queue.head * 2 > queue.items.length) {
        queue.items = queue.items.slice(queue.head);
        queue.head = 0;
      }
    }
  }
}
