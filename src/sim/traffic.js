// Builds the simulated world and fills it with ordinary life: people move, text, call, check
// their balance, cross borders and fly. Much of it looks a bit like an attack, on purpose.

import { shortestTrip, country } from '../lib/geo.js';
import { Network } from './network.js';
import { Phone, Register, Switch, TextCentre, Wallet, plus } from './nodes.js';
import { DIVISIONS, HOME, PARTNERS, personName } from './world.js';

const HOUR = 3600;
const DAY = 86400;

/** What people write, in English and in Bangla. */
const CHAT = ['On my way, see you soon', 'আসছি, একটু পরে দেখা হবে'];
const OFFER = ['Your pack ends today. Dial *121# for offers.', 'আপনার প্যাক আজ শেষ হবে। অফার পেতে *121# ডায়াল করুন।'];
const WISH = ['Happy birthday!', 'শুভ জন্মদিন!'];

export class World {
  /** options: seed, start, tap and guard as in Network, customers: how many people live here. */
  constructor({ customers = 300, visitors = 30, ...options } = {}) {
    this.net = new Network(options);
    this.random = this.net.random;
    this.operators = new Map();
    this.phones = [];
    this.guests = [];
    this.#build(HOME, DIVISIONS.map((d) => ({ name: d.name, cells: d.cells })), { home: true });
    for (const p of PARTNERS) {
      const { lat, lon } = country(p.country);
      const places = ['North', 'South'].map((name, i) => ({ name: `${p.name} ${name}`, cells: [[name, 100 + i, 9001 + i, lat + i, lon + i]] }));
      this.#build(p, places, { version: p.id === 'irrawaddy' ? 2 : 3 });
    }
    for (let i = 0; i < customers; i++) this.phones.push(this.newPhone(HOME));
    for (let i = 0; i < visitors; i++) this.guests.push(this.newPhone(this.random.pick(PARTNERS)));
  }

  get home() {
    return this.operators.get(HOME.id);
  }

  #build(operator, places, { home = false, version = 3 }) {
    const base = { operator, home, version, realm: operator.realm };
    const own = (n) => (home ? { ip: [198, 51, 100, n], pc: 0x0c00 + n, ni: 2 } : {});
    const address = (n) => operator.gt + String(n).padStart(6, '0');
    const { net } = this;
    const register = net.add(new Register({ ...base, ...own(1), name: `${operator.name} HLR`, gt: address(1), host: `hss1.${operator.realm}` }));
    const registerFor = (number) => {
      const owner = [...this.operators.values()].find((o) => number.startsWith(o.operator.number));
      return { gt: owner && owner.operator !== operator ? number : address(1), ssn: 6 };
    };
    const centre = net.add(new TextCentre({ ...base, ...own(2), name: `${operator.name} SMSC`, gt: address(10), registerFor }));
    const switches = places.map((place, i) => net.add(new Switch({
      ...base, ...own(10 + i), name: place.name, cells: place.cells, gt: address(101 + i), host: `mme${i + 1}.${operator.realm}`,
    })));
    register.wallet = new Wallet();
    net.nodes.set(operator.realm, register);
    net.routes.push([operator.number, register, operator.gt]);
    this.operators.set(operator.id, { operator, register, centre, switches });
  }

  /** A new customer who is already connected to one of the operator's own switches. */
  newPhone(operator) {
    const { random } = this;
    const { register, switches } = this.operators.get(operator.id);
    const free = (make, taken) => {
      let value = make();
      while (taken.has(value)) value = make();
      return value;
    };
    const customer = {
      name: personName(random), operator, register, money: random.int(20, 9000), forwardedTo: '', mme: undefined,
      // Never a 9 first: such numbers belong to the operator's machines.
      imsi: free(() => operator.imsi + random.int(0, 8) + random.digits(14 - operator.imsi.length), register.byImsi),
      msisdn: free(() => operator.number + random.int(0, 8) + random.digits(operator === HOME ? 7 : 6), register.byNumber),
    };
    register.addCustomer(customer);
    const phone = new Phone(customer);
    phone.at = random.pick(switches);
    phone.cell = random.pick(phone.at.cells);
    phone.at.visitors.set(customer.imsi, { phone, controlPoint: '' });
    customer.vlr = customer.msc = phone.at.gt;
    return phone;
  }

  // ---- ordinary life -------------------------------------------------------------------

  /** Start all background traffic. `pace` 1 is a normal day, 10 is ten times as busy. */
  start({ pace = 1, trips = true } = {}) {
    const { net, random } = this;
    for (const phone of this.phones) net.play(this.#life(phone, pace));
    if (!trips) return;
    // About 1 customer in 25 is abroad at any time.
    const travellers = this.phones.filter(() => random.chance(0.12));
    for (const phone of travellers) net.play(this.#traveller(phone, pace));
    for (const phone of this.guests) net.play(this.#guest(phone, pace));
    net.play(this.#foreignTexts(pace));
    net.play(this.#messageHub(pace));
    net.play(this.#registerRestart());
  }

  * #life(phone, pace) {
    const { net, random } = this;
    for (;;) {
      yield net.wait(random.wait((2.2 * HOUR) / pace));
      if (!phone.on || phone.busy) continue;
      yield* this.#something(phone);
    }
  }

  * #something(phone) {
    const { random, home } = this;
    const abroad = phone.at.operator !== phone.customer.operator;
    const dice = random.next();
    if (dice < 0.28) {
      const { switches } = this.operators.get(phone.at.operator.id);
      yield* phone.moveTo(random.pick(switches), { with4g: random.chance(0.4) });
    } else if (dice < 0.5) yield* phone.sendText(random.pick(this.phones).customer.msisdn, random.pick(CHAT), home.centre);
    else if (dice < 0.58) yield* phone.dial('*121#');
    else if (dice < 0.62) yield* phone.dial(`*500*${random.pick(this.phones).customer.msisdn}*${random.int(1, 40) * 10}#`);
    else if (dice < 0.63) yield* phone.forwardCalls(random.pick(this.phones).customer.msisdn);
    else if (dice < 0.64) yield* phone.forwardCalls('');
    else if (dice < 0.86) yield* this.#call(phone);
    else if (dice < 0.9 && abroad) yield* this.#usageCheck(phone);
    else yield* home.centre.deliver(phone.customer.msisdn, 'Shapla', random.pick(OFFER));
  }

  /** Somebody calls this phone: the gateway switch asks the register for a way to reach it. */
  * #call(phone) {
    const { register, switches } = this.home;
    yield switches[0].ask({ gt: register.gt, ssn: 6 }, 22, { msisdn: plus(phone.customer.msisdn), kind: 'basicCall', gmscAddress: plus(switches[0].gt) });
  }

  /** The home operator checks where its own customer is, for billing. Normal, but it is a PSI. */
  * #usageCheck(phone) {
    const { register } = this.home;
    yield register.ask({ gt: phone.at.gt, ssn: 7 }, 70, { imsi: phone.customer.imsi, wanted: { locationInformation: true, subscriberState: true } });
  }

  #destination() {
    const total = PARTNERS.reduce((sum, p) => sum + p.travel, 0);
    let dice = this.random.next() * total;
    return PARTNERS.find((p) => (dice -= p.travel) < 0) ?? PARTNERS[0];
  }

  * #traveller(phone, pace) {
    const { net, random } = this;
    for (;;) {
      yield net.wait(random.wait((1.5 * DAY) / pace));
      yield* this.trip(phone, this.#destination(), random.wait((1 * DAY) / pace) + 2 * HOUR);
    }
  }

  /** Go somewhere, live there for a while and come back. */
  * trip(phone, partner, stay) {
    const { net, random } = this;
    const abroad = this.operators.get(partner.id).switches;
    const { switches } = this.home;
    if (partner.border) {
      // Near a border the phone may jump between both networks within minutes.
      const hops = random.chance(0.4) ? random.int(1, 3) : 0;
      for (let i = 0; i < hops; i++) {
        yield* phone.moveTo(abroad[0]);
        yield net.wait(random.int(4, 25) * 60);
        yield* phone.moveTo(random.pick(switches));
        yield net.wait(random.int(4, 40) * 60);
      }
      yield* phone.moveTo(random.pick(abroad));
    } else yield* this.#fly(phone, partner, random.pick(abroad));
    yield net.wait(stay);
    if (partner.border) yield* phone.moveTo(random.pick(switches));
    else yield* this.#fly(phone, partner, random.pick(switches));
  }

  * #fly(phone, partner, to) {
    const { net, random } = this;
    const distance = shortestTrip(country('BD'), country(partner.country)) + random.int(200, 900);
    phone.on = false;
    yield net.wait((distance / random.int(780, 900)) * HOUR + random.int(20, 90) * 60);
    phone.on = true;
    yield* phone.moveTo(to, { with4g: random.chance(0.5) });
  }

  /** A foreign customer visits Bangladesh: now we are the visited network. */
  * #guest(phone, pace) {
    const { net, random } = this;
    const { switches } = this.home;
    const own = this.operators.get(phone.customer.operator.id);
    for (;;) {
      yield net.wait(random.wait((0.6 * DAY) / pace));
      yield* phone.moveTo(random.pick(switches), { with4g: random.chance(0.5) });
      for (let i = random.int(3, 12); i > 0; i--) {
        yield net.wait(random.wait((2 * HOUR) / pace));
        const dice = random.next();
        if (dice < 0.3) yield* phone.moveTo(random.pick(switches));
        else if (dice < 0.6) yield* own.centre.deliver(phone.customer.msisdn, plus(own.operator.number + random.digits(7)), 'How is Dhaka?');
        else if (dice < 0.75) yield* phone.dial('*100#');
        else if (dice < 0.9) yield own.register.ask({ gt: phone.at.gt, ssn: 7 }, 70, { imsi: phone.customer.imsi, wanted: { locationInformation: true } });
        else yield own.register.ask({ gt: phone.at.gt, ssn: 7 }, 7, { imsi: phone.customer.imsi, ...own.register.profile(phone.customer) });
      }
      yield* phone.moveTo(random.pick(own.switches));
    }
  }

  /** People abroad text people here. Some phones are off, so a question is not always followed by a text. */
  * #foreignTexts(pace) {
    const { net, random } = this;
    for (;;) {
      yield net.wait(random.wait((0.1 * HOUR) / pace));
      const from = this.operators.get(random.pick(PARTNERS).id);
      net.play(from.centre.deliver(random.pick(this.phones).customer.msisdn, plus(from.operator.number + random.digits(7)), random.pick(WISH)));
    }
  }

  /** A company that sends login codes and delivery notes for shops: many customers, one address. */
  * #messageHub(pace) {
    const { net, random } = this;
    const { centre } = this.operators.get('albion');
    for (;;) {
      yield net.wait(random.wait((2 * HOUR) / pace));
      for (let i = random.int(10, 60); i > 0; i--) {
        yield net.wait(random.wait(2));
        net.play(centre.deliver(random.pick(this.phones).customer.msisdn, 'ParcelPal', `Your code is ${random.digits(6)}`));
      }
    }
  }

  /** The home register restarts. Every switch registers its visitors again as soon as it hears from them. */
  * #registerRestart() {
    const { net, random } = this;
    for (;;) {
      yield net.wait(random.wait(2 * DAY));
      const { register } = this.home;
      for (const { operator, switches } of this.operators.values()) {
        for (const place of switches) {
          const affected = [...place.visitors.values()].filter((v) => v.phone.customer.operator === HOME);
          if (!affected.length && operator !== HOME) continue;
          net.play(this.#restartOne(register, place, affected));
        }
      }
    }
  }

  * #restartOne(register, place, visitors) {
    yield register.ask({ gt: place.gt, ssn: 7 }, 37, { hlrNumber: plus(register.gt) });
    for (const { phone } of visitors) {
      yield this.net.wait(this.random.wait(20));
      const { imsi } = phone.customer;
      if (phone.at !== place || !phone.on || phone.busy) continue;
      let reply = yield place.ask(place.registerOf(phone.customer), 2, { imsi, mscNumber: plus(place.gt), vlrNumber: plus(place.gt) });
      while (reply.message?.type === 'continue') reply = yield place.answerInside(reply.message, { teleservices: ['11'] });
    }
  }
}
