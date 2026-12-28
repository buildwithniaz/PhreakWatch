// SCCP (ITU-T Q.713): the layer with the sender and receiver addresses ("global titles").
// Nothing in it proves who the sender is, which is the root of most SS7 attacks.

import { DecodeError, bytes, concat, readDigits, u24, writeDigits } from '../lib/bytes.js';
import { BoundedMap } from '../lib/bounded.js';
import { branch } from '../lib/tree.js';
import { pointCode } from './sigtran.js';

const UDT = 0x09;
const UDTS = 0x0a;
const XUDT = 0x11;
const XUDTS = 0x12;
const LUDT = 0x13;
const LUDTS = 0x14;
const NAMES = { 9: 'UDT', 10: 'UDTS', 17: 'XUDT', 18: 'XUDTS', 19: 'LUDT', 20: 'LUDTS' };

/** Which program inside a network node the message is for. */
export const SUBSYSTEM = {
  0: 'unknown', 1: 'SCCP management', 5: 'MAP', 6: 'HLR', 7: 'VLR', 8: 'MSC', 9: 'EIR', 10: 'AuC', 142: 'RANAP',
  145: 'GMLC', 146: 'CAP', 147: 'gsmSCF', 148: 'SIWF', 149: 'SGSN', 150: 'GGSN', 249: 'PCAP', 250: 'BSC', 252: 'SMLC',
  254: 'BSSAP',
};
export const SSN = { hlr: 6, vlr: 7, msc: 8, gmlc: 145, scf: 147, sgsn: 149 };

const PLAN = { 1: 'E.164', 3: 'X.121', 6: 'E.212', 7: 'E.214' };

export class Sccp {
  #parts = new BoundedMap(1024);

  /** Returns { from, to, b, start, end, returned } or null while a cut message is incomplete. */
  read(b, start, end, tree) {
    const type = b[start];
    const long = type === LUDT || type === LUDTS;
    const extended = long || type === XUDT || type === XUDTS;
    const returned = type === UDTS || type === XUDTS || type === LUDTS;
    if (!NAMES[type]) return null; // connection-oriented or management: never carries MAP
    const pointers = start + (extended ? 3 : 2);
    const width = long ? 2 : 1;
    const pointer = (i) => {
      const at = pointers + i * width;
      if (at + width > end) throw new DecodeError('SCCP header is cut off', start);
      const value = long ? b[at] | (b[at + 1] << 8) : b[at];
      return value ? at + (long ? 1 : 0) + value : 0;
    };
    const part = (at, size = 1) => {
      if (!at || at + size > end) throw new DecodeError('SCCP pointer leads outside the message', start);
      const length = size === 2 ? b[at] | (b[at + 1] << 8) : b[at];
      if (at + size + length > end) throw new DecodeError('SCCP part runs past the end', at);
      return [at + size, at + size + length];
    };
    const [toAt, fromAt, dataAt] = [part(pointer(0)), part(pointer(1)), part(pointer(2), width)];
    const kids = branch(tree, 'SCCP', start, end, NAMES[type]);
    const to = readAddress(b, ...toAt, branch(kids, 'Receiver', ...toAt), kids?.at(-1));
    const from = readAddress(b, ...fromAt, branch(kids, 'Sender', ...fromAt), kids?.at(-1));
    const out = { type, from, to, returned: returned ? b[start + 1] : undefined, b, start: dataAt[0], end: dataAt[1], whole: true };

    if (extended && pointer(3)) {
      const segment = readSegment(b, pointer(3), end);
      if (segment && !(segment.first && segment.left === 0)) return this.#join(out, segment);
    }
    return out;
  }

  #join(message, segment) {
    const key = `${message.from.gt}/${message.from.pc}/${message.to.gt}/${segment.ref}`;
    const known = segment.first ? { pieces: [], left: segment.left + 1 } : this.#parts.get(key);
    if (!known || segment.left !== known.left - 1) return null;
    known.pieces.push(message.b.slice(message.start, message.end));
    known.left = segment.left;
    if (segment.left > 0) {
      this.#parts.set(key, known);
      return null;
    }
    this.#parts.delete(key);
    const all = concat(...known.pieces);
    return { ...message, b: all, start: 0, end: all.length, whole: false };
  }
}

function readSegment(b, start, end) {
  let at = start;
  while (at + 2 <= end && b[at] !== 0) {
    if (b[at] === 0x10 && b[at + 1] === 4 && at + 6 <= end) {
      return { first: (b[at + 2] & 128) !== 0, left: b[at + 2] & 15, ref: u24(b, at + 3) };
    }
    at += 2 + b[at + 1];
  }
  return null;
}

function readAddress(b, start, end, tree, node) {
  const out = { gt: '', plan: '', ssn: 0, pc: undefined };
  if (start >= end) return out;
  const flags = b[start];
  const format = (flags >> 2) & 15;
  let at = start + 1;
  if (flags & 1 && at + 2 <= end) {
    out.pc = (b[at] | (b[at + 1] << 8)) & 0x3fff;
    branch(tree, 'Point code', at, at + 2, pointCode(out.pc));
    at += 2;
  }
  if (flags & 2 && at < end) {
    out.ssn = b[at];
    branch(tree, 'Subsystem', at, at + 1, SUBSYSTEM[out.ssn] ?? out.ssn);
    at += 1;
  }
  // Four ways to write a global title. Format 4 is the one used between countries.
  let odd = false;
  if (format === 1) {
    odd = (b[at] & 128) !== 0;
    out.plan = 'E.164';
    at += 1;
  } else if (format === 2) at += 1;
  else if (format === 3 || format === 4) {
    out.plan = PLAN[b[at + 1] >> 4] ?? 'unknown';
    odd = (b[at + 1] & 15) === 1;
    out.national = format === 4 && (b[at + 2] & 127) === 3;
    at += format - 1;
  }
  if (format && at < end) {
    let digits = readDigits(b, at, end);
    if (odd && digits.length === (end - at) * 2) digits = digits.slice(0, -1);
    out.gt = digits;
    branch(tree, 'Global title', at, end, `${digits} (${out.plan || 'no plan'})`);
  }
  if (node) node.value = out.gt || (out.pc === undefined ? '' : pointCode(out.pc));
  return out;
}

export function writeAddress({ gt, ssn, plan = 'E.164' }) {
  const np = { 'E.164': 1, 'E.212': 6, 'E.214': 7 }[plan];
  const digits = writeDigits(gt, 0);
  return concat(bytes(0x12, ssn, 0, (np << 4) | (gt.length % 2 ? 1 : 2), 4), digits);
}

const MAX_PIECE = 200;
let nextRef = 1;

/** One TCAP message in, one or more SCCP messages out. */
export function writeSccp({ to, from }, data) {
  const a = writeAddress(to);
  const c = writeAddress(from);
  const parts = (list) => concat(...list.map((p) => concat(bytes(p.length), p)));
  if (data.length <= MAX_PIECE) {
    return [concat(bytes(UDT, 0x80, 3, 3 + a.length, 3 + a.length + c.length), parts([a, c, data]))];
  }
  const count = Math.ceil(data.length / MAX_PIECE);
  if (count > 16) throw new DecodeError('message is too long for SCCP');
  const ref = nextRef++ & 0xffffff;
  return Array.from({ length: count }, (_, i) => {
    const piece = data.subarray(i * MAX_PIECE, (i + 1) * MAX_PIECE);
    const segment = bytes(0x10, 4, (i === 0 ? 0xc0 : 0x40) | (count - 1 - i), ref >> 16, (ref >> 8) & 255, ref & 255, 0);
    const sizes = [a.length, c.length, piece.length];
    return concat(
      bytes(XUDT, 0x81, 15, 4, 4 + sizes[0], 4 + sizes[0] + sizes[1], 4 + sizes[0] + sizes[1] + sizes[2]),
      parts([a, c, piece]), segment,
    );
  });
}
