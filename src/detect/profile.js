// Who is who. A profile describes the operator we protect: its addresses, its customers and the
// networks it has roaming agreements with. Most rules come down to one question: is this sender
// allowed to ask this about that customer?

import { addCountry, country, countryOfImsi, countryOfNumber } from '../lib/geo.js';
import { realmNetwork } from '../protocol/diameter.js';
import { pointCode } from '../protocol/sigtran.js';

export class ProfileError extends Error {}

/** Finds the entry with the longest matching prefix. */
class Prefixes {
  #entries = new Map();
  #sizes = [];

  add(prefix, value) {
    this.#entries.set(prefix, value);
    if (!this.#sizes.includes(prefix.length)) this.#sizes = [...this.#sizes, prefix.length].sort((a, b) => b - a);
  }

  find(digits) {
    for (const size of this.#sizes) {
      const found = this.#entries.get(digits.slice(0, size));
      if (found && digits.length >= size) return found;
    }
    return undefined;
  }
}

/**
 * The format of a profile (also used in profile files):
 *
 *   name       "Shapla Mobile"
 *   country    "BD", ISO code of the home country
 *   imsi       ["47099"], how the identities of our SIM cards start (country and network code)
 *   numbers    ["88010"], how our customers' phone numbers start
 *   addresses  ["8801099"], how the addresses (global titles) of our own machines start
 *   realms     ["epc.mnc099.mcc470.3gppnetwork.org"], our own names in Diameter
 *   outside    { "ip": ["203.0.113."], "pc": ["4-152-1"] }, the neighbours that connect us to other
 *              networks: how their IP addresses start, or their point codes. Only with this can a
 *              forged sender be recognised, because the message itself shows no direction
 *   partners   networks with a roaming agreement: [{ name, country, imsi, addresses, realms }]
 *   places     networks that belong to no country, for example on ships:
 *              [{ id, name, calling: ["88213"], mcc: ["901"], lat, lon, radius (km) }]
 *   allow      exceptions: [{ "rule": "PW-102", "from": "9715", "why": "agreed with ..." }]
 */
export class Profile {
  #addresses = new Prefixes();
  #identities = new Prefixes();
  #numbers = new Prefixes();
  #realms = new Map();
  #unknown = new Map();

  constructor(data) {
    learnPlaces(data?.places);
    check(data);
    this.data = data;
    this.home = { id: 'home', name: data.name, country: country(data.country), home: true, partner: false };
    this.outside = { ip: data.outside?.ip ?? [], pc: data.outside?.pc ?? [] };
    this.allow = data.allow ?? [];
    this.partners = (data.partners ?? []).map((p, i) => ({ id: `p${i}`, name: p.name, country: country(p.country), home: false, partner: true }));
    this.#learn(data, this.home);
    (data.partners ?? []).forEach((p, i) => this.#learn(p, this.partners[i]));
  }

  #learn({ imsi = [], numbers = [], addresses = [], realms = [] }, network) {
    for (const prefix of imsi) this.#identities.add(prefix, network);
    for (const prefix of numbers) this.#numbers.add(prefix, network);
    for (const prefix of addresses) this.#addresses.add(prefix, network);
    for (const realm of realms) this.#realms.set(realm.toLowerCase(), network);
  }

  /** All networks we know nothing about share one entry per country. */
  #stranger(where) {
    const id = `?${where?.id ?? ''}`;
    if (!this.#unknown.has(id)) {
      this.#unknown.set(id, { id, name: where ? `an unknown network in ${where.name}` : 'an unknown network', country: where, home: false, partner: false });
    }
    return this.#unknown.get(id);
  }

  /** The network behind a sender or receiver, as named in the message. */
  networkOf({ gt = '', host = '', realm = '', national = false }) {
    if (realm || host) {
      const name = (realm || host).toLowerCase();
      const known = this.#realms.get(name) ?? this.#realms.get(name.slice(name.indexOf('.') + 1));
      return known ?? this.networkOfImsi(realmNetwork(name));
    }
    return this.networkOfAddress(national ? this.home.country.calling[0] + gt.replace(/^0/, '') : gt);
  }

  networkOfAddress(gt = '') {
    const digits = gt.replace('+', '');
    return this.#addresses.find(digits) ?? this.#stranger(countryOfNumber(digits));
  }

  networkOfImsi(imsi = '') {
    return this.#identities.find(imsi) ?? this.#stranger(countryOfImsi(imsi));
  }

  networkOfNumber(msisdn = '') {
    const digits = msisdn.replace('+', '');
    return this.#numbers.find(digits) ?? this.#stranger(countryOfNumber(digits));
  }

  /** Did this message come in over a link from another network? */
  cameFromOutside(message, sender) {
    const { ip, pc } = this.outside;
    if (message.src && ip.some((start) => message.src.startsWith(start))) return true;
    if (message.link && pc.includes(pointCode(message.link.opc))) return true;
    // Machines of the same network often leave the address out.
    return !sender.home && Boolean(message.from.gt || message.from.host || message.from.realm);
  }

  /** Is this message for us? Registers are often addressed by the number or identity of a customer. */
  isForUs(to) {
    if (!to.gt && !to.host && !to.realm) return true; // no address left, so it has arrived
    if (this.networkOf(to).home) return true;
    return Boolean(to.gt) && (to.plan === 'E.212' ? this.networkOfImsi(to.gt) : this.networkOfNumber(to.gt)).home;
  }

  /**
   * Could both be the same network? Without an entry in the profile we only know the country, and
   * then we give the sender the benefit of the doubt.
   */
  same(a, b) {
    if (a === b) return true;
    const unsure = !a.home && !b.home && (a.id[0] === '?' || b.id[0] === '?');
    return unsure && a.country !== undefined && a.country === b.country;
  }

  allowed(rule, address) {
    return this.allow.some((a) => a.rule === rule && address.startsWith(a.from));
  }
}

function learnPlaces(places) {
  if (places === undefined) return;
  const digits = (list) => Array.isArray(list) && list.every((v) => /^\d+$/.test(v));
  if (!Array.isArray(places)) throw new ProfileError('"places" must be a list');
  for (const place of places) {
    const { id, name, calling, mcc, lat, lon, radius = 0 } = place ?? {};
    if (!/^[A-Z]\w$/.test(id ?? '') || !name || !digits(calling) || !digits(mcc) || ![lat, lon, radius].every(Number.isFinite)) {
      throw new ProfileError('every entry in "places" needs id (such as "X1"), name, lat and lon as numbers, and calling and mcc as lists of digits');
    }
    if (!country(id)) addCountry({ id, name, calling, mcc, lat, lon, radius });
  }
}

function check(data) {
  if (typeof data !== 'object' || data === null) throw new ProfileError('a profile must be a JSON object');
  if (!data.name) throw new ProfileError('the profile needs a "name"');
  if (!country(data.country)) throw new ProfileError('"country" must be a two-letter code such as "BD"');
  const lists = (owner, where) => {
    for (const key of ['imsi', 'numbers', 'addresses']) {
      const list = owner[key];
      if (list !== undefined && !(Array.isArray(list) && list.every((v) => /^\d+$/.test(v)))) {
        throw new ProfileError(`"${key}" of ${where} must be a list of digits, for example ["88010"]`);
      }
    }
    if (owner.realms !== undefined && !(Array.isArray(owner.realms) && owner.realms.every((v) => typeof v === 'string'))) {
      throw new ProfileError(`"realms" of ${where} must be a list of names`);
    }
  };
  lists(data, 'the profile');
  if (!data.imsi?.length) throw new ProfileError('the profile needs "imsi", for example ["47099"]');
  if (!data.addresses?.length && !data.realms?.length) throw new ProfileError('the profile needs "addresses" or "realms" of your own machines');
  for (const key of ['ip', 'pc']) {
    const list = data.outside?.[key];
    if (list !== undefined && !(Array.isArray(list) && list.every((v) => typeof v === 'string' && v))) {
      throw new ProfileError(`"${key}" in "outside" must be a list of texts, for example ["${key === 'ip' ? '203.0.113.' : '4-152-1'}"]`);
    }
  }
  for (const p of data.partners ?? []) {
    if (!p.name) throw new ProfileError('every partner needs a "name"');
    if (!country(p.country)) throw new ProfileError(`partner ${p.name}: "country" must be a two-letter code`);
    lists(p, `partner ${p.name}`);
  }
  for (const a of data.allow ?? []) {
    if (!/^PW-\d{3}$/.test(a.rule ?? '') || !a.from) throw new ProfileError('every "allow" entry needs a "rule" such as "PW-102" and a "from"');
  }
}
