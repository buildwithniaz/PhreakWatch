// What the detector remembers about each customer: where the phone was last seen, where it is
// registered, and what strangers asked about it lately.

import { BoundedMap } from '../lib/bounded.js';
import { shortestTrip } from '../lib/geo.js';

/** Faster than any airliner, with time at the airports on top. */
export const TOP_SPEED = 1000; // km/h
const TRAIL = 12;

export class People {
  #byImsi;
  #byNumber;
  #claimed; // named only by outsiders so far. Kept apart, so that junk cannot push real customers out

  constructor(limit) {
    this.#byImsi = new BoundedMap(limit);
    this.#byNumber = new BoundedMap(limit);
    this.#claimed = new BoundedMap(Math.ceil(limit / 10));
  }

  get size() {
    return Math.max(this.#byImsi.size, this.#byNumber.size);
  }

  /** The person behind an identity or a number. `sure` means that our own network named them. */
  get(imsi, msisdn, sure = false) {
    if (!imsi && !msisdn) return undefined;
    const known = (imsi && this.#byImsi.get(imsi)) || (msisdn && this.#byNumber.get(msisdn));
    if (known) return known;
    const claimed = this.#claimed.get(imsi) ?? this.#claimed.get(msisdn);
    if (claimed) {
      if (sure) this.#name(claimed, imsi, msisdn);
      return claimed;
    }
    const person = {
      imsi: '', msisdn: '',
      seen: null, //    { network, country, time }: the last place we are sure of
      at: '', //        address of our own switch that served the phone last
      visit: null, //   { network, node, since, last, n, reasons, texts, calls }: registered abroad
      rogue: null, //   the same for a registration that we think is false, but that was accepted
      served: new Map(), // network id -> last time it served this customer
      keys: new Map(), //   network id -> { times, last }: requests for keys that were not used yet
      trail: [], //     what outsiders asked lately
      incident: null, // the story this customer is the victim of
    };
    if (sure) this.#name(person, imsi, msisdn);
    else {
      Object.assign(person, { imsi, msisdn });
      this.#claimed.set(imsi || msisdn, person);
    }
    return person;
  }

  #name(person, imsi, msisdn) {
    if (imsi) {
      person.imsi = imsi;
      this.#byImsi.set(imsi, person);
    }
    if (msisdn) {
      person.msisdn = msisdn;
      this.#byNumber.set(msisdn, person);
    }
  }

  /** Our own register said that this identity and this number belong together. */
  link(imsi, msisdn) {
    if (!imsi || !msisdn) return;
    const a = this.#byImsi.get(imsi) ?? this.#claimed.get(imsi);
    const b = this.#byNumber.get(msisdn) ?? this.#claimed.get(msisdn);
    if (a && a === b && this.#byImsi.has(imsi) && this.#byNumber.has(msisdn)) return;
    const person = a ?? b ?? this.get(imsi, msisdn, true);
    if (a && b && a !== b) {
      // Two half-known people turn out to be one.
      a.trail = [...a.trail, ...b.trail].sort((x, y) => x.time - y.time).slice(-TRAIL);
      for (const [id, k] of b.keys) if (!a.keys.has(id)) a.keys.set(id, k);
      a.incident ??= b.incident;
    }
    this.#name(person, imsi, msisdn);
    this.#claimed.delete(imsi);
    this.#claimed.delete(msisdn);
  }

  /** Remember a question from outside, in case it turns out to be the first step of an attack. */
  note(person, entry) {
    person.trail.push(entry);
    if (person.trail.length > TRAIL) person.trail.shift();
  }
}

/**
 * The trip from where the phone was last seen to `country`: { from, km, seconds, speed }, or null
 * when we do not know, or when the two countries are so close that any time is enough.
 */
export function tripTo(place, country, now) {
  if (!place?.country || !country) return null;
  const km = shortestTrip(place.country, country);
  if (km <= 0) return null;
  const seconds = Math.max(1, now - place.time);
  return { from: place.country, km, seconds, speed: (km / seconds) * 3600 };
}

export const impossible = (trip) => trip !== null && trip.speed > TOP_SPEED;

/** "14 minutes", "3 hours": for sentences. */
export function duration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  const say = (n, unit) => `${n} ${unit}${n === 1 ? '' : 's'}`;
  if (s < 90) return say(s, 'second');
  if (s < 5400) return say(Math.round(s / 60), 'minute');
  if (s < 172800) return say(Math.round(s / 3600), 'hour');
  return say(Math.round(s / 86400), 'day');
}

export const thousands = (n) => String(Math.round(n)).replace(/\B(?=(\d{3})+$)/g, ',');
