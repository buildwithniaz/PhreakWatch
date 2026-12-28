// A small phone world that runs on virtual time. Every message between two nodes is written as
// real bytes, passes the tap (where PhreakWatch listens), is decoded again and then delivered.
// Nothing here can reach a real network: packets exist only in memory or in a capture file.

import { bytes } from '../lib/bytes.js';
import { writeDiameter } from '../protocol/diameter.js';
import { Decoder } from '../protocol/message.js';
import { writeSccp } from '../protocol/sccp.js';
import { writeM3ua } from '../protocol/sigtran.js';
import { writeTcap } from '../protocol/tcap.js';
import { PPID, SctpWriter } from '../protocol/transport.js';
import { Random } from './random.js';

/** Addresses from the ranges reserved for documentation (RFC 5737). */
const EXCHANGE = { ip: [192, 0, 2, 10], pc: 0x0c8a };
const CARRIER = { ip: [203, 0, 113, 10], pc: 0x24c1, ni: 0 };
const DIAMETER_EDGE = { ip: [192, 0, 2, 20] };
const DIAMETER_CARRIER = { ip: [203, 0, 113, 20] };

export class Network {
  #queue = [];
  #serial = 0;
  #decoder = new Decoder();
  #links = new Map();
  #count = 0;

  /**
   * start   first time stamp, in seconds
   * tap     called with every packet: { n, time, link, data, label }
   * guard   called with every decoded message, returns false to stop it (firewall mode), or a
   *         script that decides later
   *
   * A label says which staged attack a packet belongs to, and `route` on a message says which
   * machines really send and get it. Neither is part of the packet, so the detector does not know
   * them. The accuracy test and the map on the website use them.
   */
  constructor({ seed = 1, start = 0, tap = () => {}, guard = () => true } = {}) {
    Object.assign(this, { now: start, tap, guard });
    this.random = new Random(seed);
    this.nodes = new Map(); // by global title or Diameter host
    this.routes = []; // [prefix of customer numbers, register, prefix of node addresses]
  }

  // ---- time ----------------------------------------------------------------------------

  after(seconds, action) {
    const event = { time: this.now + Math.max(0, seconds), serial: this.#serial++, action };
    const q = this.#queue;
    let i = q.push(event) - 1;
    while (i > 0) {
      const up = (i - 1) >> 1;
      if (!earlier(event, q[up])) break;
      q[i] = q[up];
      i = up;
    }
    q[i] = event;
  }

  /** Let the world run until the given time, or until `stop()` says that something interesting happened. */
  run(until, stop) {
    const q = this.#queue;
    while (q.length && q[0].time <= until) {
      const event = q[0];
      const last = q.pop();
      if (q.length) {
        let i = 0;
        for (;;) {
          let next = 2 * i + 1;
          if (next >= q.length) break;
          if (next + 1 < q.length && earlier(q[next + 1], q[next])) next++;
          if (!earlier(q[next], last)) break;
          q[i] = q[next];
          i = next;
        }
        q[i] = last;
      }
      this.now = event.time;
      event.action();
      if (stop?.()) return;
    }
    this.now = Math.max(this.now, until);
  }

  get idle() {
    return this.#queue.length === 0;
  }

  /**
   * Run a script that reads like a story: `yield wait(5)`, `const answer = yield node.ask(...)`.
   * What is yielded is a function that gets a "continue with this value" callback.
   */
  play(script) {
    const step = (value) => {
      const { done, value: effect } = script.next(value);
      if (!done) effect(step);
    };
    step();
  }

  wait(seconds) {
    return (resume) => this.after(seconds, resume);
  }

  // ---- messages ------------------------------------------------------------------------

  add(node) {
    if (node.gt) this.nodes.set(node.gt, node);
    if (node.host) this.nodes.set(node.host, node);
    node.net = this;
    return node;
  }

  /** The node a message is for. Diameter answers go back to whoever started the session. */
  find({ to, dtid, proto }) {
    if (proto === 'Diameter') return this.nodes.get(dtid ? dtid.split(';')[0] : to.host || to.realm);
    // A customer number leads to the register. An address that no machine uses leads nowhere.
    return this.nodes.get(to.gt) ?? this.routes.find(([numbers, , machines]) => to.gt.startsWith(numbers) && !to.gt.startsWith(machines))?.[1];
  }

  /** Send one SS7 message. `spoof` puts somebody else's address in the sender field. */
  sendSs7(node, to, message, parts, { label, spoof } = {}) {
    const from = { gt: spoof ?? node.gt, ssn: node.ssn };
    const wire = writeSccp({ to, from }, writeTcap(message, parts));
    const path = node.home ? node : CARRIER;
    const ours = this.#passesUs(node, { to, proto: 'MAP' });
    for (const piece of wire) {
      const m3ua = writeM3ua({ opc: path.pc, dpc: EXCHANGE.pc, ni: path.ni ?? 2, sls: this.#count & 15, context: 1 }, piece);
      this.#transmit(this.#link(ours ? 'ss7' : 'away', path.ip, EXCHANGE.ip, 2905), m3ua, PPID.m3ua, { node, label, ours });
    }
  }

  /** `to` is { host, realm }, or { session } for an answer. */
  sendDiameter(node, message, avps, { label, to = {} } = {}) {
    const path = node.home ? node : DIAMETER_CARRIER;
    const data = writeDiameter(message, avps);
    const ours = this.#passesUs(node, { to, dtid: to.session, proto: 'Diameter' });
    this.#transmit(this.#link(ours ? 'dia' : 'away4g', path.ip, DIAMETER_EDGE.ip, 3868), data, PPID.diameter, { node, label, ours });
  }

  /** Two foreign networks talk to each other directly. We never see that. */
  #passesUs(node, message) {
    if (node.home) return true;
    const target = this.find(message);
    return !target || target.home;
  }

  #link(kind, src, dst, port) {
    const key = `${kind}/${src}`;
    if (!this.#links.has(key)) {
      const seedTag = this.#links.size * 7919 + 4242;
      this.#links.set(key, new SctpWriter({ src: bytes(...src), dst: bytes(...dst), sport: port, dport: port, tag: seedTag, tsn: 1 }));
    }
    return this.#links.get(key);
  }

  #transmit(link, data, ppid, { node, label, ours }) {
    for (const frame of link.frames(data, ppid)) {
      const packet = { n: ours ? ++this.#count : 0, time: this.now, link: 1, data: frame, label };
      if (ours) this.tap(packet);
      for (const message of this.#decoder.read(packet)) {
        const target = this.find(message);
        Object.assign(message, { label, route: { from: node, to: target } });
        const verdict = ours ? this.guard(message, packet) : true;
        if (verdict === false) continue;
        const deliver = () => {
          const delay = 0.02 + this.random.next() * (message.link?.ni === 0 ? 0.35 : 0.06);
          if (target) this.after(delay, () => target.receive(message));
        };
        // A guard may take its time: it can return a script that ends with true or false.
        if (typeof verdict === 'object') this.play(waitFor(verdict, deliver));
        else deliver();
      }
    }
  }
}

function* waitFor(script, deliver) {
  if ((yield* script) !== false) deliver();
}

const earlier = (a, b) => a.time < b.time || (a.time === b.time && a.serial < b.serial);
