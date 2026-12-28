// The text message itself, as the phone receives it (3GPP TS 23.040).
// Two fields matter most to a detector: the protocol id, which can make a message invisible to
// the user, and the header, which can address the SIM card instead of the person.

import { DecodeError, bytes, concat, readDigits, writeDigits } from '../lib/bytes.js';
import { branch } from '../lib/tree.js';
import { alphabet, readGsm7, readUcs2, writeGsm7, writeText } from './text.js';

/**
 * direction 'mt' is towards a phone (SMS-DELIVER), 'mo' is from a phone (SMS-SUBMIT).
 * Returns { kind, party, protocol, coding, text, silent, forSim, part, reserved }.
 */
export function readSms(b, direction, tree) {
  if (b.length < 2) throw new DecodeError('text message is too short');
  const type = b[0] & 3;
  // The standard tells phones to treat the reserved type 3 like a normal text, so it must not hide one from us.
  const deliver = direction === 'mt' && (type === 0 || type === 3);
  if (!deliver && !(direction === 'mo' && type === 1)) return { kind: type ? 'report' : 'other' };
  let at = deliver ? 1 : 2;

  const digits = b[at];
  const size = Math.ceil(digits / 2);
  if (at + 2 + size + 2 > b.length) throw new DecodeError('text message is cut off');
  const party = readParty(b, at + 1, at + 2 + size, digits);
  const kids = branch(tree, 'Text message', 0, b.length);
  branch(kids, deliver ? 'Sender shown on the phone' : 'Sent to', at, at + 2 + size, party);
  at += 2 + size;

  const out = { kind: deliver ? 'deliver' : 'submit', party, protocol: b[at], coding: b[at + 1], reserved: type === 3 };
  branch(kids, 'Protocol id', at, at + 1, PROTOCOL[out.protocol] ?? out.protocol);
  branch(kids, 'Coding', at + 1, at + 2, `${alphabet(out.coding)} (${out.coding})`);
  at += 2;
  if (deliver) at += 7; // time stamp
  else at += [0, 7, 1, 7][(b[0] >> 3) & 3]; // validity period
  if (at >= b.length) throw new DecodeError('text message is cut off');

  const length = b[at];
  const body = at + 1;
  let header = 0;
  if (b[0] & 64) {
    header = Math.min(1 + b[body], b.length - body);
    for (let i = body + 1; i + 1 < body + header; i += 2 + b[i + 1]) {
      const [id, n] = [b[i], b[i + 1]];
      if (i + 2 + n > body + header) break;
      if (id === 0 && n === 3) out.part = `${b[i + 4]} of ${b[i + 3]}`;
      if (id === 8 && n === 4) out.part = `${b[i + 5]} of ${b[i + 4]}`;
      if (id >= 0x70 && id <= 0x7f) out.toolkit = true;
      if (id === 5 && n === 4) out.port = (b[i + 2] << 8) | b[i + 3];
    }
  }
  const letters = alphabet(out.coding);
  if (letters === 'gsm7') {
    const skip = Math.ceil((header * 8) / 7);
    out.text = readGsm7(b, body, b.length, Math.max(0, length - skip), skip * 7);
  } else if (letters === 'ucs2') out.text = readUcs2(b, body + header, b.length);
  else out.text = `${Math.max(0, b.length - body - header)} bytes of data`;
  branch(kids, 'Content', at, b.length, out.text);

  // Two ways to reach a phone without a trace: "type 0", and "switch the voicemail sign off, then throw this away".
  out.silent = deliver && (out.protocol === 0x40 || (out.coding & 0xf8) === 0xc0);
  // 0x7F is "SIM data download": the phone hands the content to the SIM card.
  out.forSim = out.protocol === 0x7f || (out.toolkit === true && letters === 'data');
  return out;
}

const PROTOCOL = { 0: 'normal message', 0x40: 'type 0 (silent)', 0x7f: 'SIM data download', 0x41: 'replace message 1' };

function readParty(b, at, end, digits) {
  const type = (b[at] >> 4) & 7;
  if (type === 5) return readGsm7(b, at + 1, end, Math.floor((digits * 4) / 7)); // a name such as "MyBank"
  return (type === 1 ? '+' : '') + readDigits(b, at + 1, end);
}

function writeParty(party) {
  if (/^\+?\d+$/.test(party)) {
    const digits = party.replace('+', '');
    return concat(bytes(digits.length, party[0] === '+' ? 0x91 : 0x81), writeDigits(digits));
  }
  const { data, letters } = writeGsm7(party);
  return concat(bytes(Math.ceil((letters * 7) / 4), 0xd0), data);
}

const swap = (n) => ((n % 10) << 4) | Math.floor(n / 10);

/** Simulator only. `forSim` builds the outer shape of a SIM command without any real command. */
export function writeSms({ direction = 'mt', party, text = '', protocol = 0, time = 0, forSim = false }) {
  const first = direction === 'mt' ? 0x04 : 0x01;
  const { coding, data, letters } = writeText(text);
  let stamp = bytes();
  if (direction === 'mt') {
    const d = new Date(time * 1000);
    stamp = bytes(...[d.getUTCFullYear() % 100, d.getUTCMonth() + 1, d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()].map(swap), 0);
  }
  if (forSim) {
    const body = concat(bytes(2, 0x70, 0), new Uint8Array(24)); // header, then zeros in place of a command
    return concat(bytes(first | 64), writeParty(party), bytes(0x7f, 0xf6), stamp, bytes(body.length), body);
  }
  const reference = direction === 'mt' ? bytes() : bytes(0);
  return concat(bytes(first), reference, writeParty(party), bytes(protocol, coding), stamp, bytes(letters), data);
}
