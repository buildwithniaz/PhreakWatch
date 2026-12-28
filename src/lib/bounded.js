// Memory limits. An intrusion detector must survive a flood of junk aimed at itself.

/** A Map that forgets its oldest entries when it is full. */
export class BoundedMap extends Map {
  constructor(limit) {
    super();
    this.limit = limit;
  }

  set(key, value) {
    if (this.size >= this.limit && !this.has(key)) this.#forget();
    return super.set(key, value);
  }

  /**
   * Forgets an eighth at once. Looking for the oldest entry one by one gets very slow, because a
   * Map first has to walk past the places of everything that was deleted before.
   */
  #forget() {
    let left = Math.ceil(this.limit / 8);
    for (const key of this.keys()) {
      this.delete(key);
      if (--left <= 0) return;
    }
  }

  /** Get an entry and mark it as recently used. Creates it when it is missing. */
  touch(key, create) {
    let value = this.get(key);
    if (value === undefined) {
      value = create();
    } else this.delete(key);
    this.set(key, value);
    return value;
  }
}
