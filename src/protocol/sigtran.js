// The layers that carry phone signalling over IP: M3UA, M2PA, M2UA, and MTP3 underneath.
// Each returns the "envelope" of an SCCP message, or null for link housekeeping.

import { DecodeError, be16, be32, bytes, concat, u16, u32 } from '../lib/bytes.js';
import { branch } from '../lib/tree.js';

const SCCP = 3;
export const NETWORK = { 0: 'international', 1: 'international (spare)', 2: 'national', 3: 'national (spare)' };

/** M3UA (RFC 4666), M2UA (RFC 3331) and M2PA (RFC 4165) share the same 8-byte header. */
export function readSigtran(kind, b, start, end, tree) {
  if (start + 8 > end || b[start] !== 1) throw new DecodeError(`not ${kind.toUpperCase()}`, start);
  const cls = b[start + 2];
  const type = b[start + 3];
  const limit = Math.min(end, start + u32(b, start + 4));

  if (kind === 'm2pa') {
    if (cls !== 11 || type !== 1) return null;
    // 8 bytes of sequence numbers, 1 priority byte, then MTP3. Empty messages only acknowledge.
    if (start + 18 > limit) return null;
    branch(tree, 'M2PA', start, start + 17);
    return readMtp3(b, start + 17, limit, tree);
  }

  if (kind === 'm3ua' ? cls !== 1 || type !== 1 : cls !== 6 || type !== 1) return null;
  const kids = branch(tree, kind.toUpperCase(), start, limit, 'data');
  let at = start + 8;
  while (at + 4 <= limit) {
    const tag = u16(b, at);
    const size = u16(b, at + 2);
    if (size < 4 || at + size > limit) throw new DecodeError('parameter length is wrong', at);
    const body = at + 4;
    if (kind === 'm2ua' && (tag === 0x300 || tag === 0x301)) return readMtp3(b, body, at + size, tree);
    if (kind === 'm3ua' && tag === 0x210) {
      if (size < 16) throw new DecodeError('protocol data is too short', at);
      const out = {
        opc: u32(b, body), dpc: u32(b, body + 4), service: b[body + 8], ni: b[body + 9], sls: b[body + 11],
        start: body + 12, end: at + size,
      };
      branch(kids, 'Sender point code', body, body + 4, pointCode(out.opc));
      branch(kids, 'Receiver point code', body + 4, body + 8, pointCode(out.dpc));
      branch(kids, 'Network', body + 9, body + 10, NETWORK[out.ni] ?? out.ni);
      return out.service === SCCP ? out : null;
    }
    at += (size + 3) & ~3;
  }
  return null;
}

/** ITU MTP3: 14-bit addresses, as used outside North America, China and Japan. */
export function readMtp3(b, start, end, tree) {
  if (start + 5 > end) throw new DecodeError('MTP3 message is too short', start);
  const label = (b[start + 1] | (b[start + 2] << 8) | (b[start + 3] << 16) | (b[start + 4] << 24)) >>> 0;
  const out = {
    service: b[start] & 15, ni: b[start] >> 6, dpc: label & 0x3fff, opc: (label >>> 14) & 0x3fff, sls: label >>> 28,
    start: start + 5, end,
  };
  branch(tree, 'MTP3', start, start + 5, `${pointCode(out.opc)} to ${pointCode(out.dpc)}`);
  return out.service === SCCP ? out : null;
}

/** International point codes are written zone-area-point, for example 4-141-2. */
export const pointCode = (pc) => (pc < 0x4000 ? `${pc >> 11}-${(pc >> 3) & 255}-${pc & 7}` : String(pc));

export function writeM3ua({ opc, dpc, ni, sls = 0, context }, data) {
  const parameter = (tag, body) => concat(be16(tag), be16(4 + body.length), body, new Uint8Array(-body.length & 3));
  const body = concat(
    context === undefined ? bytes() : parameter(0x0006, be32(context)),
    parameter(0x0210, concat(be32(opc), be32(dpc), bytes(SCCP, ni, 0, sls), data)),
  );
  return concat(bytes(1, 0, 1, 1), be32(8 + body.length), body);
}
