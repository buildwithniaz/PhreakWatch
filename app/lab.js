// The stage behind the website: a simulated operator, the detector between it and the rest of the
// world, and one customer who gets attacked. Nothing is drawn here, so the tests can run exactly
// what the page shows.

import { Engine } from '../src/detect/engine.js';
import { Profile } from '../src/detect/profile.js';
import { country } from '../src/lib/geo.js';
import { ATTACKS, launch } from '../src/sim/attacks.js';
import { Firewall } from '../src/sim/firewall.js';
import { World } from '../src/sim/traffic.js';
import { HOME, PROFILE } from '../src/sim/world.js';

const MINUTE = 60;
const HOUR = 3600;
const START = Date.UTC(2026, 11, 20, 20) / 1000; // two o'clock at night in Dhaka
const MONEY = 8500;

export class Lab {
  #events = [];
  #packet;
  #running = false;
  #runs = 0;

  /** `hours` of ordinary life pass before the page starts, so that the detector knows the network. */
  constructor({ seed = 7, customers = 120, visitors = 24, pace = 2, hours = 12 } = {}) {
    this.engine = new Engine(new Profile(PROFILE), { onIncident: (incident) => this.#news(incident) });
    this.world = new World({ seed, start: START, customers, visitors, tap: (packet) => { this.#packet = packet; } });
    this.net = this.world.net;
    this.ready = START + hours * HOUR;
    this.kit = undefined;
    const firewall = new Firewall(this.world, this.engine);
    firewall.onResult = (result, message) => this.#message(result, message);

    const { home } = this.world;
    this.victim = this.world.newPhone(HOME);
    const { customer } = this.victim;
    Object.assign(customer, { name: 'Nusrat', money: MONEY });
    this.victim.onText = (sms) => this.#push({ kind: 'text', sms, time: this.now });
    home.register.wallet.onTransfer = (who, amount, to) => who === customer && this.#push({ kind: 'money', amount, to, left: who.money });
    this.world.start({ pace });
    this.net.play(this.#life());
  }

  get now() {
    return this.net.now;
  }

  get protect() {
    return this.engine.enforce;
  }

  set protect(on) {
    this.engine.enforce = on;
  }

  /** Let ordinary life go on for some seconds. Returns the messages that crossed the border. */
  live(seconds) {
    this.net.run(this.now + seconds);
    return this.#take();
  }

  /** Get everything back to normal, then begin an attack. */
  start(id) {
    if (this.kit && !this.kit.done) this.net.run(this.now + 24 * HOUR, () => this.kit.done);
    for (const incident of this.engine.incidents.all) if (!incident.closed) this.engine.incidents.close(incident);
    this.#running = true;
    this.net.play(this.#repair());
    this.net.run(this.now + 15 * MINUTE);
    this.#take();
    this.quietUntil = undefined;
    this.kit = launch(this.world, id, this.victim, {
      run: ++this.#runs,
      say: (text) => this.#push({ kind: 'say', text }),
      steal: (what, value) => this.#push({ kind: 'steal', what, value }),
    });
  }

  /** Let time run until the attack does something. Returns what happened, or null when it is over. */
  next() {
    if (!this.#running) return null;
    while (!this.#events.length) {
      // Some things only show a little later, for example that no text followed a question.
      if (this.kit.done) this.quietUntil ??= this.now + 5 * MINUTE;
      if (this.now >= this.quietUntil) {
        this.#running = false;
        return null;
      }
      this.net.run(this.quietUntil ?? this.now + HOUR, () => this.#events.length > 0 || (this.kit.done && !this.quietUntil));
    }
    return this.#take();
  }

  /** The incident that the current attack has caused, if any. */
  get incident() {
    return this.engine.incidents.all.findLast((incident) => !incident.closed);
  }

  /** Where the home network thinks the phone is: { place, right }. */
  get believed() {
    const { victim, net } = this;
    const { imsi, vlr, mme } = victim.customer;
    const away = [vlr, mme?.host].map((id) => net.nodes.get(id)).find((node) => node && !node.home);
    if (away) return { place: country(away.operator.country).name, right: false };
    const node = net.nodes.get(vlr);
    if (!node?.visitors.has(imsi)) return { place: 'Nowhere', right: false };
    return { place: this.place, right: true };
  }

  /** Where the phone really is. */
  get place() {
    return `${this.victim.cell[0]}, ${this.victim.at.name}`;
  }

  #take() {
    const events = this.#events;
    this.#events = [];
    return events;
  }

  #push(event) {
    this.#events.push(event);
  }

  #news(incident) {
    if (incident.closed || !this.#running) return;
    // One message can change an incident several times. Once is enough for the page.
    if (this.#events.at(-1)?.kind !== 'incident') this.#push({ kind: 'incident', incident });
  }

  #message(result, message) {
    const { from, to } = message.route;
    const attack = Boolean(message.label);
    const event = { kind: 'message', message, result, packet: this.#packet, from, to, attack, about: this.#concerns(message) };
    if (this.#running ? !attack && !event.about : from.home && (!to || to.home)) return;
    // The verdict about a message comes before the message itself: turn that around for the reader.
    const events = this.#events;
    events.splice(events.at(-1)?.kind === 'incident' ? -1 : events.length, 0, event);
  }

  /** Is this message about our victim? */
  #concerns(message) {
    const { imsi, msisdn } = this.victim.customer;
    return message.target === imsi || message.parts.some(({ data }) => {
      const ids = [data.imsi, data.msisdn, data.to?.imsi, data.subscriber?.imsi, data.subscriber?.msisdn, data.identity?.imsi];
      return ids.some((id) => id && (id === imsi || id === `+${msisdn}`));
    });
  }

  /** The victim stays in Dhaka and does what people do. */
  * #life() {
    const { net, victim } = this;
    const { random, home: { switches: [dhaka], centre } } = this.world;
    for (let i = 0; ; i++) {
      yield net.wait(random.int(15, 45) * MINUTE);
      if (this.#running || victim.busy) continue;
      if (i % 3 === 0) yield* victim.moveTo(dhaka, { with4g: true });
      else if (i % 3 === 1) yield* victim.dial('*121#');
      else yield* centre.deliver(victim.customer.msisdn, 'Shapla', 'Your pack ends today. Dial *121# for offers.');
    }
  }

  /** What an operator does after an attack: the phone registers again and the changes are undone. */
  * #repair() {
    const { victim } = this;
    const { customer } = victim;
    Object.assign(customer, { money: MONEY, forwardedTo: '' });
    const [dhaka] = this.world.home.switches;
    yield* victim.moveTo(dhaka, { cell: dhaka.cells[0], with4g: true });
  }
}

export { ATTACKS };
