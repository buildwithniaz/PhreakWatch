// Diameter S6a (3GPP TS 29.272): what 4G networks speak in place of SS7. The questions are the
// same (where is this customer, may they register here), so the attacks are too.

import { DecodeError, ascii, be24, be32, bytes, concat, fromAscii, readDigits, toHex, u24, u32, writeDigits } from '../lib/bytes.js';
import { plmnBytes, readPlmn } from '../lib/schema.js';
import { branch } from '../lib/tree.js';

export const S6A = 16777251;
const TGPP = 10415;

/** code: [name, short name] */
export const COMMANDS = {
  300: ['User-Authorization', 'UAR'], 301: ['Server-Assignment', 'SAR'], 303: ['Multimedia-Auth', 'MAR'], 306: ['User-Data', 'UDR'],
  316: ['Update-Location', 'ULR'], 317: ['Cancel-Location', 'CLR'], 318: ['Authentication-Information', 'AIR'],
  319: ['Insert-Subscriber-Data', 'IDR'], 320: ['Delete-Subscriber-Data', 'DSR'], 321: ['Purge-UE', 'PUR'], 322: ['Reset', 'RSR'],
  323: ['Notify', 'NOR'], 324: ['ME-Identity-Check', 'ECR'], 8388620: ['Provide-Location', 'PLR'], 8388621: ['Location-Report', 'LRR'],
  8388622: ['LCS-Routing-Info', 'RIR'], 8388645: ['MO-Forward-Short-Message', 'OFR'], 8388646: ['MT-Forward-Short-Message', 'TFR'],
  8388647: ['Send-Routing-Info-for-SM', 'SRR'], 8388648: ['Alert-Service-Centre', 'ALR'], 8388649: ['Report-SM-Delivery-Status', 'RDR'],
};

const TEXT = { read: (b, s, e) => ascii(b, s, e), write: fromAscii };
const NUMBER = { read: (b, s, e) => (e - s === 4 ? u32(b, s) : toHex(b.subarray(s, e))), write: be32 };
const BLOB = { read: (b, s, e) => toHex(b.subarray(s, e)), write: (v) => v };
const BYTES = { read: (b, s, e) => b.slice(s, e), write: (v) => v, show: (v) => toHex(v) };
const DIGITS = { read: (b, s, e) => readDigits(b, s, e), write: (v) => writeDigits(v) };
const GROUP = { group: true };
const PLMN = { read: (b, s) => readPlmn(b, s), write: (v) => plmnBytes(...v.split('-')) };
/** 4G cell: network, then a 28-bit number (mast and antenna). */
const ECGI = {
  read: (b, s) => `${readPlmn(b, s)}-${u32(b, s + 3) & 0xfffffff}`,
  write: (v) => {
    const [mcc, mnc, cell] = v.split('-');
    return concat(plmnBytes(mcc, mnc), be32(+cell));
  },
};
const TAI = {
  read: (b, s) => `${readPlmn(b, s)}-${(b[s + 3] << 8) | b[s + 4]}`,
  write: (v) => {
    const [mcc, mnc, area] = v.split('-');
    return concat(plmnBytes(mcc, mnc), bytes(+area >> 8, +area & 255));
  },
};

/** [name, code, type, vendor, smallest valid size] */
const AVPS = [
  ['User-Name', 1, TEXT], ['Auth-Application-Id', 258, NUMBER], ['Vendor-Specific-Application-Id', 260, GROUP], ['Session-Id', 263, TEXT],
  ['Origin-Host', 264, TEXT], ['Vendor-Id', 266, NUMBER], ['Result-Code', 268, NUMBER], ['Auth-Session-State', 277, NUMBER],
  ['Route-Record', 282, TEXT], ['Destination-Realm', 283, TEXT], ['Destination-Host', 293, TEXT], ['Origin-Realm', 296, TEXT],
  ['Experimental-Result', 297, GROUP], ['Experimental-Result-Code', 298, NUMBER], ['Service-Selection', 493, TEXT],
  ['MSISDN', 701, DIGITS, TGPP], ['RAT-Type', 1032, NUMBER, TGPP], ['Subscription-Data', 1400, GROUP, TGPP],
  ['ULR-Flags', 1405, NUMBER, TGPP], ['ULA-Flags', 1406, NUMBER, TGPP], ['Visited-PLMN-Id', 1407, PLMN, TGPP, 3],
  ['Requested-EUTRAN-Authentication-Info', 1408, GROUP, TGPP], ['Number-Of-Requested-Vectors', 1410, NUMBER, TGPP],
  ['Authentication-Info', 1413, GROUP, TGPP], ['E-UTRAN-Vector', 1414, GROUP, TGPP], ['Cancellation-Type', 1420, NUMBER, TGPP],
  ['Subscriber-Status', 1424, NUMBER, TGPP], ['IDA-Flags', 1441, NUMBER, TGPP], ['RAND', 1447, BLOB, TGPP], ['XRES', 1448, BLOB, TGPP],
  ['AUTN', 1449, BLOB, TGPP], ['KASME', 1450, BLOB, TGPP], ['IDR-Flags', 1490, NUMBER, TGPP], ['EPS-User-State', 1495, GROUP, TGPP],
  ['EPS-Location-Information', 1496, GROUP, TGPP], ['MME-Location-Information', 1600, GROUP, TGPP],
  ['E-UTRAN-Cell-Global-Identity', 1602, ECGI, TGPP, 7], ['Tracking-Area-Identity', 1603, TAI, TGPP, 5],
  ['Age-Of-Location-Information', 1611, NUMBER, TGPP], ['GMLC-Address', 2405, BLOB, TGPP], ['User-Identifier', 3102, GROUP, TGPP],
  ['SC-Address', 3300, DIGITS, TGPP], ['SM-RP-UI', 3301, BYTES, TGPP],
].map(([name, code, type, vendor = 0, least = 0]) => ({ name, code, type, vendor, least }));
const BY_CODE = new Map(AVPS.map((a) => [`${a.vendor}/${a.code}`, a]));
const BY_NAME = new Map(AVPS.map((a) => [a.name, a]));

const MAX_DEPTH = 8;

/**
 * Returns { request, error, code, app, hop, end2end, avps }. `avps` maps each name to its value,
 * the first one wins when a name comes twice, and `repeated` lists names that did.
 */
export function readDiameter(b, start, end, cx) {
  if (start + 20 > end || b[start] !== 1) throw new DecodeError('not a Diameter message', start);
  const size = u24(b, start + 1);
  if (size < 20 || start + size > end) throw new DecodeError('Diameter length is wrong', start);
  const flags = b[start + 4];
  const out = {
    request: (flags & 128) !== 0, error: (flags & 32) !== 0, code: u24(b, start + 5), app: u32(b, start + 8),
    hop: toHex(b.subarray(start + 12, start + 16)), end2end: toHex(b.subarray(start + 16, start + 20)), repeated: [],
  };
  const name = COMMANDS[out.code]?.[0] ?? out.code;
  const kids = branch(cx.tree, 'Diameter', start, start + size, `${name} ${out.request ? 'request' : 'answer'}`);
  out.avps = readAvps(b, start + 20, start + size, kids, out.repeated, 0);
  return out;
}

function readAvps(b, start, end, tree, repeated, depth) {
  if (depth > MAX_DEPTH) throw new DecodeError('nested too deeply', start);
  const out = {};
  let at = start;
  while (at + 8 <= end) {
    const code = u32(b, at);
    const flags = b[at + 4];
    const size = u24(b, at + 5);
    const head = flags & 128 ? 12 : 8;
    if (size < head || at + size > end) throw new DecodeError('Diameter field length is wrong', at);
    const vendor = flags & 128 ? u32(b, at + 8) : 0;
    const avp = BY_CODE.get(`${vendor}/${code}`);
    const body = at + head;
    if (avp && size - head >= avp.least) {
      let value;
      if (avp.type.group) {
        value = readAvps(b, body, at + size, branch(tree, avp.name, at, at + size), repeated, depth + 1);
      } else {
        value = avp.type.read(b, body, at + size);
        branch(tree, avp.name, at, at + size, avp.type.show?.(value) ?? value);
      }
      if (avp.name === 'Route-Record') (out[avp.name] ??= []).push(value);
      else if (out[avp.name] === undefined) out[avp.name] = value;
      else if (depth === 0) repeated.push(avp.name);
    } else branch(tree, `Field ${code}`, at, at + size);
    at += (size + 3) & ~3;
  }
  return out;
}

/** "epc.mnc099.mcc470.3gppnetwork.org" -> "47099". Empty when the name is not in that form. */
export function realmNetwork(name = '') {
  const m = /mnc(\d{2,3})\.mcc(\d{3})\.3gppnetwork\.org$/i.exec(name);
  return m ? m[2] + (m[1].length === 3 && m[1][0] === '0' ? m[1].slice(1) : m[1]) : '';
}

export const realmFor = (mcc, mnc) => `epc.mnc${mnc.padStart(3, '0')}.mcc${mcc}.3gppnetwork.org`;

// ---- writing ---------------------------------------------------------------------------

/** avps: list of [name, value], where a group's value is again such a list. */
export function writeDiameter({ request = true, error = false, code, app = S6A, hop, end2end = hop }, avps) {
  const body = concat(...avps.map(writeAvp));
  const flags = (request ? 128 : 0) | 64 | (error ? 32 : 0);
  return concat(bytes(1), be24(20 + body.length), bytes(flags), be24(code), be32(app), be32(hop), be32(end2end), body);
}

function writeAvp([name, value]) {
  const avp = BY_NAME.get(name);
  if (!avp) throw new DecodeError(`unknown Diameter field ${name}`);
  const body = avp.type.group ? concat(...value.map(writeAvp)) : avp.type.write(value);
  const head = avp.vendor ? 12 : 8;
  return concat(
    be32(avp.code), bytes(avp.vendor ? 0xc0 : 0x40), be24(head + body.length), avp.vendor ? be32(avp.vendor) : bytes(), body,
    new Uint8Array(-body.length & 3),
  );
}
