// Turns captured packets into plain messages that the detection engine can reason about.
// SS7 and Diameter end up in the same shape, so one set of rules covers 2G to 4G.

import { DecodeError } from '../lib/bytes.js';
import { BoundedMap } from '../lib/bounded.js';
import { findBranch, moveTree } from '../lib/tree.js';
import { COMMANDS, readDiameter } from './diameter.js';
import { ERRORS, OPERATIONS, readContext, readMap } from './map.js';
import { Sccp } from './sccp.js';
import { readMtp3, readSigtran } from './sigtran.js';
import { readSms } from './sms.js';
import { readTcap } from './tcap.js';
import { Transport } from './transport.js';

/** Subsystem numbers of services that are not MAP (radio side, CAMEL, prepaid). */
const NOT_MAP = new Set([1, 142, 146, 241, 249, 250, 251, 252, 253, 254]);
/** Machines that speak nothing but MAP: HLR, VLR, MSC, EIR, AuC, GMLC and SGSN. */
const ONLY_MAP = new Set([5, 6, 7, 8, 9, 10, 145, 149]);

/**
 * A message:
 *   n, time      number and time of the packet
 *   proto        'MAP' or 'Diameter'
 *   type         'begin' | 'continue' | 'end' | 'abort' (a Diameter request is a begin, an answer an end)
 *   from, to     { gt, ssn, pc } for SS7, { host, realm } for Diameter
 *   link         { opc, dpc, ni }: the neighbour it came through
 *   otid, dtid   conversation numbers
 *   context      { number, version } of the MAP service, or null
 *   oddService   the name of the service when a MAP machine is asked for one that is not MAP
 *   target       IMSI from the MAP dialogue
 *   parts        [{ kind, id, code, name, short, data, error, sms, towardsPhone }]
 *   notes        oddities found while decoding
 *   broken       why the message could not be read, or undefined
 *   cut          true when the capture holds only the first part of the packet
 *   missing      how many chunks the capture has lost so far, or undefined when nobody can tell
 *   raw          the bytes of the conversation layer, which stay the same on their way (SS7 only)
 */
export class Decoder {
  #transport = new Transport();
  #sccp = new Sccp();
  #foreign = new BoundedMap(20000); // conversations that turned out not to be MAP
  stats = { packets: 0, messages: 0, other: 0 };

  /** All messages completed by this packet (usually none or one). Never throws on bad input. */
  read(packet, tree) {
    this.stats.packets++;
    const out = [];
    let units = [];
    try {
      units = this.#transport.read(packet.data, packet.link, tree);
    } catch (error) {
      if (!(error instanceof DecodeError)) throw error;
    }
    for (const unit of units) {
      const message = this.#readUnit(unit, packet, tree);
      if (message) out.push(message);
      else this.stats.other++;
    }
    this.stats.messages += out.length;
    return out;
  }

  #readUnit(unit, packet, tree) {
    const m = {
      n: packet.n, time: packet.time, proto: 'MAP', type: '', from: {}, to: {}, link: null, otid: '', dtid: '', context: null,
      target: '', parts: [], notes: [], broken: undefined, cut: Boolean(packet.cut), src: unit.src, dst: unit.dst,
      missing: this.#transport.numbered ? this.#transport.missing : undefined,
    };
    // Put-together messages do not line up with one frame, so they get no tree.
    const cx = { notes: m.notes, tree: unit.whole ? tree : undefined };
    try {
      if (unit.kind === 'diameter') return this.#readDiameter(unit, m, cx);
      return this.#readSs7(unit, m, cx);
    } catch (error) {
      if (!(error instanceof DecodeError)) throw error;
      m.broken = error.message;
      // Junk that never reached a readable address is noise, not a message.
      return m.from.gt || m.from.host || m.from.pc !== undefined ? m : null;
    }
  }

  #readSs7(unit, m, cx) {
    let at = { start: unit.start, end: unit.end };
    if (unit.kind === 'mtp3') at = readMtp3(unit.b, unit.start, unit.end, cx.tree);
    else if (unit.kind !== 'sccp') at = readSigtran(unit.kind, unit.b, unit.start, unit.end, cx.tree);
    if (!at) return null;
    m.link = { opc: at.opc, dpc: at.dpc, ni: at.ni };
    const s = this.#sccp.read(unit.b, at.start, at.end, cx.tree);
    if (!s) return null;
    m.from = s.from;
    m.to = s.to;
    if (s.returned !== undefined) {
      m.type = 'returned'; // the network could not deliver it and sent it back
      m.reason = s.returned;
      return m;
    }
    // The receiver decides what language this is. What the sender says about itself proves nothing, so it must not
    // be enough to make us look away.
    const forOthers = NOT_MAP.has(s.to.ssn);
    if (forOthers && NOT_MAP.has(s.from.ssn)) return null;
    if (!s.whole) cx.tree = undefined;

    m.raw = s.b.subarray(s.start, s.end);
    const t = readTcap(s.b, s.start, s.end, cx);
    m.type = t.type;
    m.otid = t.otid;
    m.dtid = t.dtid;
    m.target = t.target;
    m.context = readContext(t.context);
    const mine = `${m.from.gt}/${t.otid}`;
    const theirs = `${m.to.gt}/${t.dtid}`;
    const opens = t.type === 'begin';
    if (t.context && !m.context && opens && ONLY_MAP.has(s.to.ssn)) m.oddService = t.context;
    else if ((t.context && !m.context) || (t.dtid && this.#foreign.has(theirs)) || (forOthers && opens)) {
      if (t.otid) this.#foreign.set(mine, true);
      return null; // CAMEL and other services share the same transport
    }
    for (const part of t.parts) m.parts.push(this.#readPart(s.b, part, cx));
    return m;
  }

  #readPart(b, part, cx) {
    const out = { kind: part.kind, id: part.id, code: part.code, name: '', short: '', global: part.global, data: {}, error: '' };
    if (part.kind === 'error') {
      out.error = ERRORS[part.code] ?? `error ${part.code}`;
      readMap(b, part, undefined, cx);
      return out;
    }
    // Operations have small numbers. The long "global" spelling is never used by real equipment,
    // but some of it accepts one that ends in the normal number.
    const code = part.global ? Number(part.code.split('.').at(-1)) : part.code;
    const op = OPERATIONS[code];
    out.code = code;
    out.name = op?.name ?? (code === undefined ? '' : `operation ${code}`);
    out.short = op?.short ?? '';
    try {
      out.data = readMap(b, part, code, cx);
      if (out.data.message && (code === 44 || code === 46) && part.kind === 'invoke') {
        // Older versions use one operation for both directions. Phones always write to a text centre. Texts for a
        // phone name the phone, or nobody when they follow another text in the same conversation.
        out.towardsPhone = code === 44 || !out.data.to?.smsc;
        readText(out, out.data.message, 'message', cx);
      }
    } catch (error) {
      if (!(error instanceof DecodeError)) throw error;
      cx.notes.push({ code: 'unreadable', at: error.at, field: error.message });
    }
    return out;
  }

  #readDiameter(unit, m, cx) {
    m.proto = 'Diameter';
    const d = readDiameter(unit.b, unit.start, unit.end, cx);
    if (d.code < 300 && !d.avps['User-Name']) return null; // keep-alive and connection set-up
    const [name, short] = COMMANDS[d.code] ?? [`command ${d.code}`, ''];
    const a = d.avps;
    m.type = d.request ? 'begin' : 'end';
    m.from = { host: a['Origin-Host'] ?? '', realm: a['Origin-Realm'] ?? '' };
    m.to = { host: a['Destination-Host'] ?? '', realm: a['Destination-Realm'] ?? '' };
    m.path = a['Route-Record'] ?? [];
    // The session id comes back unchanged in the answer, so it pairs both halves.
    if (d.request) m.otid = a['Session-Id'] ?? d.end2end;
    else m.dtid = a['Session-Id'] ?? d.end2end;
    m.target = (a['User-Name'] ?? '').replace(/@.*$/, '');
    if (d.repeated.length) m.notes.push({ code: 'repeated', at: unit.start, field: d.repeated.join(', ') });
    const result = a['Result-Code'] ?? a['Experimental-Result']?.['Experimental-Result-Code'];
    const failed = !d.request && (d.error || (result !== undefined && result >= 3000));
    const part = {
      kind: d.request ? 'invoke' : failed ? 'error' : 'result', id: 0, code: d.code, name, short, global: false, data: a,
      error: failed ? DIAMETER_ERRORS[result] ?? `error ${result}` : '',
    };
    m.parts.push(part);
    if (d.request && a['SM-RP-UI']) {
      part.towardsPhone = short === 'TFR';
      readText(part, a['SM-RP-UI'], 'SM-RP-UI', cx);
    }
    return m;
  }
}

/** Looks into the text message that a part carries in `field`. */
function readText(part, message, field, cx) {
  const inside = cx.tree && [];
  try {
    part.sms = readSms(message, part.towardsPhone ? 'mt' : 'mo', inside);
  } catch (error) {
    if (!(error instanceof DecodeError)) throw error;
    cx.notes.push({ code: 'unreadable', field: error.message });
  }
  const node = inside && findBranch(cx.tree.slice(-1), field);
  const at = node && node.end - message.length;
  if (node) Object.assign(node, { value: '', kids: moveTree(inside, at) });
  if (part.sms?.reserved) cx.notes.push({ code: 'reserved', at });
}

const DIAMETER_ERRORS = {
  3002: 'unableToDeliver', 3003: 'realmNotServed', 5001: 'unknownUser', 5003: 'authorizationRejected', 5004: 'roamingNotAllowed',
  5012: 'unableToComply', 5420: 'unknownSubscription', 5421: 'radioTypeNotAllowed', 5423: 'unknownServingNode',
};

/** Everything about one packet for a human: a labelled tree, with offsets into packet.data. */
export function inspect(packet) {
  const tree = [];
  const messages = new Decoder().read(packet, tree);
  return { tree, messages };
}
