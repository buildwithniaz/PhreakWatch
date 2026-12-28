// Works out which network a capture belongs to when nobody tells us. The home network takes part
// in nearly every message, the others only in some. Good enough to try a capture quickly. For
// real use, write a profile: only that knows the roaming partners.

import { countryOfImsi, countryOfNumber } from '../lib/geo.js';
import { realmNetwork } from '../protocol/diameter.js';
import { pointCode } from '../protocol/sigtran.js';

const CLEAR = 0.75; // the home country must be part of this share of all messages
const MOST = 20000;

/** Countries whose network codes have three digits (the rest use two). */
const LONG_MNC = new Set(['302', '310', '311', '312', '313', '314', '315', '316', '334', '338', '342', '344', '346', '348', '352', '354', '356', '358', '360', '365', '366', '376', '405', '708', '722', '732', '750']);
const networkCode = (imsi) => imsi.slice(0, LONG_MNC.has(imsi.slice(0, 3)) ? 6 : 5);

class Count extends Map {
  add(key) {
    if (this.has(key) || this.size < MOST) this.set(key, (this.get(key) ?? 0) + 1);
  }

  /** Keys, most frequent first. */
  get order() {
    return [...this].sort((a, b) => b[1] - a[1]).map(([key]) => key);
  }
}

export class Guess {
  #messages = 0;
  #countries = new Count();
  #addresses = new Count(); // "BD 88010" -> times
  #identities = new Count();
  #realms = new Count();
  #sources = new Map(); // neighbour -> countries of the senders behind it

  add(m) {
    if (this.#messages >= 200000) return;
    const sides = [m.from, m.to].map(sideOf);
    const known = new Set(sides.map((side) => side.country).filter(Boolean));
    if (!known.size) return;
    this.#messages++;
    for (const country of known) this.#countries.add(country);
    for (const { country, address, realm, identity } of sides) {
      if (!country) continue; // a made-up address, for example
      if (address) this.#addresses.add(`${country.id} ${address.slice(0, country.calling[0].length + 2)}`);
      if (realm) this.#realms.add(`${country.id} ${realm}`);
      if (identity) this.#identities.add(identity);
    }
    const imsi = m.target || m.parts.map(({ data }) => data.imsi ?? data.to?.imsi ?? data.identity?.imsi ?? data.subscriber?.imsi).find(Boolean);
    if (imsi) this.#identities.add(networkCode(imsi));
    const source = m.src || (m.link ? pointCode(m.link.opc) : '');
    if (!source || !sides[0].country) return;
    if (!this.#sources.has(source) && this.#sources.size < 1000) this.#sources.set(source, new Count());
    this.#sources.get(source)?.add(sides[0].country);
  }

  /** Returns { profile, sure }, or undefined when nothing speaks for any network. */
  get result() {
    const [home, second] = this.#countries.order;
    if (!home) return undefined;
    const share = (country) => (this.#countries.get(country) ?? 0) / this.#messages;
    const of = (list, id) => list.order.filter((key) => key.startsWith(`${id} `)).map((key) => key.slice(id.length + 1));
    const addresses = this.#most(of(this.#addresses, home.id), (key) => this.#addresses.get(`${home.id} ${key}`));
    const realms = of(this.#realms, home.id).slice(0, 1);
    const imsi = this.#identities.order.filter((code) => countryOfImsi(code) === home).slice(0, 1);
    if (!imsi.length) imsi.push(realms[0] ? realmNetwork(realms[0]) : home.mcc[0]);
    // A neighbour that mostly passes on messages from other countries is a way out of our network.
    const outside = [...this.#sources].filter(([, countries]) => countries.order[0] !== home).map(([source]) => source);
    return {
      sure: share(home) >= CLEAR && share(home) - share(second) >= 0.1,
      profile: {
        name: `The network in ${home.name}`, country: home.id, imsi, numbers: addresses.length ? addresses : [home.calling[0]], addresses, realms,
        outside: { ip: outside.filter((s) => /[.:]/.test(s)), pc: outside.filter((s) => !/[.:]/.test(s)) }, partners: [],
      },
    };
  }

  /** The most frequent entry, and others that are nearly as frequent. */
  #most(keys, times) {
    return keys.filter((key) => times(key) >= times(keys[0]) / 3);
  }
}

function sideOf({ gt, plan, host, realm }) {
  if (realm || host) {
    const name = (realm || host).toLowerCase();
    const identity = realmNetwork(name);
    return { country: countryOfImsi(identity), realm: name, identity };
  }
  if (!gt) return {};
  if (plan === 'E.212') return { country: countryOfImsi(gt) };
  // Only full addresses count. Short ones have no country in front.
  return gt.length < 8 ? {} : { country: countryOfNumber(gt), address: gt };
}
