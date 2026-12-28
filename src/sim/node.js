// The building block for everything that talks on the simulated network. It keeps track of open
// conversations, so that a script can simply write: const answer = yield node.ask(...).

import { contextOid, OPERATIONS, writeMap } from '../protocol/map.js';
import { writePart } from '../protocol/tcap.js';

const REPLY_TIMEOUT = 20;

export class Node {
  #waiting = new Map();
  #serial = 0;

  /** home: one of the operator's own nodes. version: the MAP version it speaks. */
  constructor({ name = '', gt, ssn, host, realm, ip, pc, home = false, version = 3, operator }) {
    Object.assign(this, { name, gt, ssn, host, realm, ip, pc, home, version, operator });
    this.net = undefined; // set by Network.add
  }

  newId() {
    this.#serial ||= this.net.random.int(1, 0x5fffffff);
    this.#serial += this.net.random.int(1, 90);
    return this.#serial;
  }

  expect(id, resume) {
    this.#waiting.set(id, resume);
    this.net.after(REPLY_TIMEOUT, () => {
      if (this.#waiting.get(id) === resume && this.#waiting.delete(id)) resume({ timeout: true });
    });
  }

  /**
   * Ask another node something. The script continues with { data, error, timeout, message }.
   *
   * options.target    subscriber named in the dialogue (USSD and call forwarding need it)
   * options.version   MAP version for this question
   * options.label     which staged attack this belongs to, see Network
   * The rest exists for the attack scripts:
   * options.spoof     sender address to show in place of our own
   * options.longTags  names of fields to hide with odd tags
   * options.before, options.after   extra components in the same message
   * options.context, options.globalCode, options.id   service, operation code and component
   *                   number that do not fit
   */
  ask(to, code, data, options = {}) {
    return (resume) => {
      const id = this.newId().toString(16).padStart(8, '0');
      const service = options.context ?? contextOid(OPERATIONS[code].contexts[0], options.version ?? this.version);
      this.expect(id, resume);
      const parts = [...(options.before ?? []), invoke(code, data, options), ...(options.after ?? [])];
      this.net.sendSs7(this, to, { type: 'begin', otid: id, target: options.target, context: service }, parts, options);
    };
  }

  /** Answer a question that came back inside our own conversation, then wait for the next message. */
  answerInside(message, data) {
    return (resume) => {
      const [part] = message.parts;
      this.expect(message.dtid, resume);
      this.net.sendSs7(this, message.from, { type: 'continue', otid: message.dtid, dtid: message.otid }, [result(part, data)], { label: message.label });
    };
  }

  /** The same for Diameter. `fields` is a list of [name, value], `spoof` is { host, realm }. */
  askDiameter({ realm, host }, code, fields, { label, spoof = this } = {}) {
    return (resume) => {
      const hop = this.newId();
      const session = `${this.host};${Math.floor(this.net.now)};${hop}`;
      this.expect(session, resume);
      this.net.sendDiameter(this, { code, hop }, [
        ['Session-Id', session], ['Auth-Session-State', 1], ['Origin-Host', spoof.host], ['Origin-Realm', spoof.realm],
        ...(host ? [['Destination-Host', host]] : []), ['Destination-Realm', realm], ...fields,
      ], { label, to: { host, realm } });
    };
  }

  receive(message) {
    const resume = this.#waiting.get(message.dtid);
    if (resume) {
      this.#waiting.delete(message.dtid);
      const part = message.parts[0];
      resume({ data: part?.data, error: part?.error || undefined, message });
      return;
    }
    if (message.type !== 'begin') return;
    const questions = message.parts.filter((part) => part.kind === 'invoke');
    questions.forEach((part, i) => {
      const call = message.proto === 'Diameter' ? new DiameterCall(this, message, part) : new Call(this, message, part);
      // With several questions in one message only the last answer goes back.
      call.quiet = i < questions.length - 1;
      this.net.play(this.serve(part.short, part.data, call));
    });
  }

  /** What this node does when it is asked something. A generator, see Network.play. */
  // eslint-disable-next-line require-yield
  * serve(operation, data, call) {
    call.fail(21); // facility not supported
  }
}

export const invoke = (code, data, { longTags, globalCode, id = 1 } = {}) => writePart({
  kind: 'invoke', id, code: globalCode ?? code, global: Boolean(globalCode), param: writeMap(code, 'invoke', data, longTags),
});

const result = (part, data) => writePart({
  kind: 'result', id: part.id, code: data ? part.code : undefined, param: data ? writeMap(part.code, 'result', data) : undefined,
});

/** The answering side of one SS7 question. */
class Call {
  #mine = '';
  #theirs;

  constructor(node, message, part) {
    Object.assign(this, { node, message, part, from: message.from, label: message.label });
    this.#theirs = message.otid;
    const { data } = part;
    this.imsi = data.imsi ?? data.subscriber?.imsi ?? data.to?.imsi ?? data.identity?.imsi ?? data.identity?.both?.imsi ?? message.target;
  }

  #send(type, parts) {
    if (this.quiet) return;
    const { context } = this.message;
    const first = !this.#mine;
    if (type === 'continue') this.#mine ||= this.node.newId().toString(16).padStart(8, '0');
    this.node.net.sendSs7(this.node, this.from, {
      type, otid: type === 'continue' ? this.#mine : '', dtid: this.#theirs, accept: true,
      context: first && context ? contextOid(context.number, context.version) : '',
    }, parts, { label: this.label });
  }

  answer(data) {
    this.#send('end', [result(this.part, data)]);
  }

  fail(code) {
    this.#send('end', [writePart({ kind: 'error', id: this.part.id, code })]);
  }

  /** Ask something back inside the same conversation. */
  askBack(code, data) {
    return (resume) => {
      this.#send('continue', [writePart({ kind: 'invoke', id: 2, code, param: writeMap(code, 'invoke', data) })]);
      this.node.expect(this.#mine, resume);
    };
  }
}

/** The answering side of one Diameter question. */
class DiameterCall {
  constructor(node, message, part) {
    Object.assign(this, { node, message, part, from: message.from, label: message.label, imsi: message.target });
  }

  #send(fields) {
    const { node, message, part } = this;
    node.net.sendDiameter(node, { request: false, code: part.code, hop: node.newId() }, [
      ['Session-Id', message.otid], ['Auth-Session-State', 1], ['Origin-Host', node.host], ['Origin-Realm', node.realm], ...fields,
    ], { label: this.label, to: { session: message.otid } });
  }

  answer(fields = []) {
    this.#send([['Result-Code', 2001], ...fields]);
  }

  fail(code) {
    this.#send([['Experimental-Result', [['Vendor-Id', 10415], ['Experimental-Result-Code', code]]]]);
  }
}
