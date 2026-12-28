// The machines inside a mobile operator: the customer register, the switches with their visitor
// lists, the text message centre and the prepaid wallet. They trust what they are told, as most
// real ones did for decades. That is what makes the attacks work.

import { writeSms } from '../protocol/sms.js';
import { SSN } from '../protocol/sccp.js';
import { Node } from './node.js';

export const plus = (digits) => `+${digits.replace('+', '')}`;
export const bare = (digits = '') => digits.replace('+', '');

/** HLR and HSS: who the customers are and which switch serves them right now. */
export class Register extends Node {
  constructor(options) {
    super({ ssn: SSN.hlr, ...options });
    this.byImsi = new Map();
    this.byNumber = new Map();
    this.wallet = undefined;
  }

  addCustomer(customer) {
    this.byImsi.set(customer.imsi, customer);
    this.byNumber.set(customer.msisdn, customer);
  }

  find(call, data) {
    return this.byImsi.get(call.imsi) ?? this.byNumber.get(bare(data.msisdn ?? data.subscriber?.msisdn));
  }

  * serve(operation, data, call) {
    const c = this.find(call, data);
    if (operation === 'RESET') return call.answer();
    if (!c) return call.fail(call.message.proto === 'Diameter' ? 5001 : 1);
    const { label } = call;

    switch (operation) {
      case 'SAI': {
        const count = Math.min(5, data.vectors ?? 5);
        return call.answer(this.#vectors(count, call.message.context?.version ?? 3));
      }
      case 'UL': {
        const reply = yield call.askBack(7, this.profile(c));
        if (reply.timeout || reply.error) return call.fail(34);
        const before = c.vlr;
        c.vlr = bare(data.vlrNumber);
        c.msc = bare(data.mscNumber);
        call.answer({ hlrNumber: plus(this.gt) });
        if (before && before !== c.vlr) {
          yield this.ask({ gt: before, ssn: SSN.vlr }, 3, { identity: { imsi: c.imsi }, reason: 'updateProcedure' }, { label });
        }
        return undefined;
      }
      case 'PMS':
        if (bare(data.vlrNumber) === c.vlr) c.vlr = c.msc = '';
        return call.answer();
      case 'SRISM':
        if (!c.vlr) return call.fail(27);
        return call.answer({ imsi: c.imsi, route: { mscNumber: plus(c.msc) } });
      case 'SRI': {
        if (c.forwardedTo) return call.answer({ imsi: c.imsi, roamingNumber: plus(c.forwardedTo) });
        if (!c.vlr) return call.fail(27);
        const reply = yield this.ask({ gt: c.vlr, ssn: SSN.vlr }, 4, { imsi: c.imsi, mscNumber: plus(c.msc), msisdn: plus(c.msisdn) }, { label });
        return reply.data?.roamingNumber ? call.answer({ imsi: c.imsi, roamingNumber: reply.data.roamingNumber }) : call.fail(27);
      }
      case 'ATI': {
        if (!c.vlr) return call.fail(27);
        const reply = yield this.ask({ gt: c.vlr, ssn: SSN.vlr }, 70, { imsi: c.imsi, wanted: data.wanted }, { label });
        return reply.data ? call.answer(reply.data) : call.fail(27);
      }
      case 'SIMSI': return call.answer({ imsi: c.imsi });
      case 'SRIGPRS': return call.answer({ sgsnAddress: '04c6336414' });
      case 'REGSS':
        c.forwardedTo = bare(data.forwardedTo);
        return call.answer({ forwarding: { service: data.service, features: [{ status: '07', forwardedTo: data.forwardedTo }] } });
      case 'ERASS':
        c.forwardedTo = '';
        return call.answer({ forwarding: { service: data.service, features: [{ status: '04' }] } });
      case 'USSD': return call.answer({ coding: '0f', text: this.wallet ? this.wallet.run(c, data.text) : 'Balance: 50.00' });
      case 'RD': return call.answer({ hlrNumber: plus(this.gt) });
      case 'RSM': case 'RSDS': return call.answer();

      case 'AIR': return call.answer([['Authentication-Info', [['E-UTRAN-Vector', this.#vector4g()]]]]);
      case 'ULR': {
        const before = c.mme;
        c.mme = { host: call.from.host, realm: call.from.realm };
        call.answer([['ULA-Flags', 1], ['Subscription-Data', [['Subscriber-Status', 0], ['MSISDN', c.msisdn]]]]);
        if (before && before.host !== c.mme.host) yield this.askDiameter(before, 317, [['User-Name', c.imsi], ['Cancellation-Type', 0]], { label });
        return undefined;
      }
      case 'PUR':
        if (c.mme?.host === call.from.host) c.mme = undefined;
        return call.answer();
      case 'NOR': return call.answer();
      default: return call.fail(call.message.proto === 'Diameter' ? 5012 : 21);
    }
  }

  profile(c) {
    return {
      msisdn: plus(c.msisdn), category: '0a', status: 'serviceGranted', bearerServices: ['1f'], teleservices: ['11', '21', '22'],
    };
  }

  #vectors(count, version) {
    const { random } = this.net;
    if (version < 3) {
      return { $form: 'triplets', triplets: Array.from({ length: count }, () => ({ rand: random.hex(16), sres: random.hex(4), kc: random.hex(8) })) };
    }
    return { sets: { quintets: Array.from({ length: count }, () => ({ rand: random.hex(16), xres: random.hex(8), ck: random.hex(16), ik: random.hex(16), autn: random.hex(16) })) } };
  }

  #vector4g() {
    const blob = (n) => Uint8Array.from({ length: n }, () => this.net.random.int(0, 255));
    return [['RAND', blob(16)], ['XRES', blob(8)], ['AUTN', blob(16)], ['KASME', blob(32)]];
  }
}

/** MSC with its VLR, and the 4G MME next to it: serves the phones that are in its area. */
export class Switch extends Node {
  constructor(options) {
    super({ ssn: SSN.vlr, ...options });
    this.visitors = new Map(); // imsi -> { phone, controlPoint }
    this.cells = options.cells ?? [];
  }

  * serve(operation, data, call) {
    const visitor = this.visitors.get(call.imsi);
    switch (operation) {
      case 'CL':
        this.visitors.delete(call.imsi);
        return call.answer();
      case 'PSI':
        if (!visitor) return call.fail(27);
        return call.answer({ subscriberInfo: { location: this.#location(visitor.phone, data.wanted), state: visitor.phone.at === this && visitor.phone.on ? { idle: true } : { notReachable: 'imsiDetached' } } });
      case 'PRN':
        if (!visitor) return call.fail(27);
        return call.answer({ roamingNumber: plus(`${this.gt.slice(0, -4)}7${this.net.random.digits(3)}`) });
      case 'ISD':
        if (!visitor) return call.fail(1);
        if (data.camel?.callTriggers) visitor.controlPoint = bare(data.camel.callTriggers.triggers[0].controlPoint);
        return call.answer({ teleservices: ['11'] });
      case 'DSD':
        if (!visitor) return call.fail(1);
        visitor.barred = true;
        return call.answer();
      case 'MTFSM': case 'MOFSM':
        if (!visitor) return call.fail(27);
        if (!visitor.phone.on) return call.fail(6);
        visitor.phone.receiveText(call.part.sms, call);
        return call.answer({});
      case 'USSN': case 'USSR':
        if (!visitor) return call.fail(27);
        visitor.phone.receiveText({ party: 'Network', text: data.text }, call);
        return call.answer();
      case 'PSL':
        if (!visitor) return call.fail(27);
        return call.answer({ position: this.#location(visitor.phone).position, ageInMinutes: 0 });

      case 'IDR': {
        if (!visitor) return call.fail(5001);
        const wantsPlace = (data['IDR-Flags'] ?? 0) & 0x18;
        const [, area, cell] = visitor.phone.cell;
        const { mcc, mnc } = this.operator;
        return call.answer(wantsPlace ? [['IDA-Flags', 0], ['EPS-Location-Information', [['MME-Location-Information', [
          ['E-UTRAN-Cell-Global-Identity', `${mcc}-${mnc}-${cell}`], ['Tracking-Area-Identity', `${mcc}-${mnc}-${area}`], ['Age-Of-Location-Information', 0],
        ]]]]] : []);
      }
      case 'CLR':
        this.visitors.delete(call.imsi);
        return call.answer();
      case 'DSR': return call.answer();
      default: return call.fail(call.message.proto === 'Diameter' ? 5012 : 21);
    }
  }

  /** With `currentLocation` the switch pages the phone first, so the answer is fresh if it is there. */
  #location(phone, wanted) {
    const here = phone.at === this && phone.on;
    const [, area, cell, lat, lon] = here ? phone.cell : this.cells[0];
    const { mcc, mnc } = this.operator;
    const paged = here && Boolean(wanted?.currentLocation);
    return {
      ageInMinutes: paged ? 0 : this.net.random.int(1, 12) + (here ? 0 : 60), position: { lat, lon, metres: 500 }, vlrNumber: plus(this.gt),
      cell: { id: `${mcc}-${mnc}-${area}-${cell}` }, ...(paged ? { justPaged: true } : {}),
    };
  }

  /** Where the register of this customer is. Between countries the address is made from the IMSI. */
  registerOf(customer) {
    const { operator } = customer;
    if (operator === this.operator) return { gt: customer.register.gt, ssn: SSN.hlr };
    return { gt: operator.number + customer.imsi.slice(operator.imsi.length), ssn: SSN.hlr, plan: 'E.214' };
  }

  /** A phone switches on or arrives in this area. */
  * register(phone, { label } = {}) {
    const { customer } = phone;
    const { imsi } = customer;
    const to = this.registerOf(customer);
    const old = this.version < 3;
    yield this.ask(to, 56, old ? { $form: 'imsi', imsi } : { imsi, vectors: 5, nodeType: 'vlr' }, { label });
    let reply = yield this.ask(to, 2, { imsi, mscNumber: plus(this.gt), vlrNumber: plus(this.gt) }, { label });
    this.visitors.set(imsi, { phone, controlPoint: '' });
    while (reply.message?.type === 'continue') reply = yield this.answerInside(reply.message, { teleservices: ['11'] });
    if (reply.error || reply.timeout) this.visitors.delete(imsi);
    return !reply.error && !reply.timeout;
  }

  /** The same over 4G. */
  * register4g(phone, { label } = {}) {
    const { imsi, operator } = phone.customer;
    const to = { realm: operator.realm };
    const visited = `${this.operator.mcc}-${this.operator.mnc}`;
    yield this.askDiameter(to, 318, [['User-Name', imsi], ['Visited-PLMN-Id', visited], ['Requested-EUTRAN-Authentication-Info', [['Number-Of-Requested-Vectors', 1]]]], { label });
    const reply = yield this.askDiameter(to, 316, [['User-Name', imsi], ['RAT-Type', 1004], ['ULR-Flags', 34], ['Visited-PLMN-Id', visited]], { label });
    if (!reply.error && !reply.timeout) this.visitors.set(imsi, { phone, controlPoint: '' });
  }
}

/** SMSC: takes texts in and finds the phone they are for. */
export class TextCentre extends Node {
  constructor(options) {
    super({ ssn: SSN.msc, ...options });
    this.registerFor = options.registerFor; // number -> register address
  }

  * serve(operation, data, call) {
    if (operation === 'MOFSM' && call.part.sms) {
      call.answer({});
      const { party, text } = call.part.sms;
      yield* this.deliver(bare(party), data.from.msisdn ?? 'unknown', text, { label: call.label });
      return undefined;
    }
    if (operation === 'ASC') return call.answer();
    return call.fail(21);
  }

  /** Two steps, as in a real network: ask where the phone is, then send the text there. */
  * deliver(to, from, text, { label, protocol } = {}) {
    const route = yield this.ask(this.registerFor(to), 45, { msisdn: plus(to), priority: true, serviceCentre: plus(this.gt) }, { label });
    if (!route.data?.imsi) return false;
    const old = this.version < 3;
    const message = writeSms({ party: from, text, time: this.net.now, protocol });
    const sent = yield this.ask({ gt: bare(route.data.route.mscNumber), ssn: SSN.msc }, old ? 46 : 44, {
      to: { imsi: route.data.imsi }, from: { smsc: plus(this.gt) }, message,
    }, { label, ...(old ? { context: `0.4.0.0.1.0.25.${this.version}` } : {}) });
    return !sent.error && !sent.timeout;
  }
}

/** Prepaid balance and mobile money, reached by dialling codes such as *121# or *500*...#. */
export class Wallet {
  run(customer, code) {
    const send = /^\*500\*(\d+)\*(\d+)#$/.exec(code);
    if (!send) return `Balance: Tk ${customer.money.toFixed(2)}`;
    const amount = Math.min(customer.money, +send[2]);
    customer.money -= amount;
    this.onTransfer?.(customer, amount, send[1]);
    return `Sent Tk ${amount} to ${send[1]}. Balance: Tk ${customer.money.toFixed(2)}`;
  }
}

/** A phone and the person who carries it. */
export class Phone {
  constructor(customer) {
    this.customer = customer;
    this.on = true;
    this.busy = false; // while it registers
    this.at = undefined; // the Switch that serves it
    this.cell = undefined;
    this.onText = undefined; // called for every text that arrives
  }

  receiveText(sms, call) {
    this.onText?.(sms, call);
  }

  /** Move into the area of another switch and register there. */
  * moveTo(place, { cell, label, with4g = false } = {}) {
    while (this.busy) yield place.net.wait(1);
    this.busy = true;
    this.cell = cell ?? place.net.random.pick(place.cells);
    this.at = place;
    yield* place.register(this, { label });
    if (with4g) yield* place.register4g(this, { label });
    this.busy = false;
  }

  * sendText(to, text, centre, { label } = {}) {
    const { msisdn } = this.customer;
    yield this.at.ask({ gt: centre.gt, ssn: SSN.msc }, 46, {
      to: { smsc: plus(centre.gt) }, from: { msisdn: plus(msisdn) }, message: writeSms({ direction: 'mo', party: plus(to), text }),
    }, { label });
  }

  * dial(code, { label } = {}) {
    const { customer } = this;
    return yield this.at.ask(this.at.registerOf(customer), 59, { text: code, msisdn: plus(customer.msisdn) }, { target: customer.imsi, label });
  }

  * forwardCalls(to, { label } = {}) {
    const { customer } = this;
    const register = this.at.registerOf(customer);
    if (to) yield this.at.ask(register, 10, { service: '21', forwardedTo: plus(to) }, { target: customer.imsi, label });
    else yield this.at.ask(register, 11, { service: '21' }, { target: customer.imsi, label });
  }
}
