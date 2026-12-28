// Byte helpers shared by every decoder and encoder. Works in Node and in the browser.

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

/** Thrown by decoders when a message is broken. Never lets a bad packet stop the program. */
export class DecodeError extends Error {
  constructor(message, at = 0) {
    super(message);
    this.name = 'DecodeError';
    this.at = at;
  }
}

export function toHex(bytes, separator = '') {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += (i && separator ? separator : '') + HEX[bytes[i]];
  return out;
}

/** The value of one hex digit. */
function nibble(text, at) {
  const code = text.charCodeAt(at) | 32;
  return code > 96 ? code - 87 : code - 48;
}

/** Accepts "62 0a 48", "0x620a48" and "62:0a:48". */
export function fromHex(text) {
  const clean = text.replace(/0x/gi, '').replace(/[\s:,.-]/g, '');
  if (/[^0-9a-f]/i.test(clean)) throw new DecodeError('not a hex string');
  if (clean.length % 2) throw new DecodeError('hex string has an odd number of digits');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = (nibble(clean, i * 2) << 4) | nibble(clean, i * 2 + 1);
  return out;
}

export function concat(...parts) {
  let size = 0;
  for (let i = 0; i < parts.length; i++) size += parts[i].length;
  const out = new Uint8Array(size);
  let at = 0;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    // Messages are made of many tiny pieces, and for those a loop is much faster than set().
    if (part.length > 32) out.set(part, at);
    else for (let k = 0; k < part.length; k++) out[at + k] = part[k];
    at += part.length;
  }
  return out;
}

/** A loop, because making a byte array directly from a list is several times slower. */
export function bytes(...values) {
  const out = new Uint8Array(values.length);
  for (let i = 0; i < out.length; i++) out[i] = values[i];
  return out;
}

export const u16 = (b, i) => (b[i] << 8) | b[i + 1];
export const u24 = (b, i) => (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
export const u32 = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;

export const be16 = (v) => bytes((v >> 8) & 255, v & 255);
export const be24 = (v) => bytes((v >> 16) & 255, (v >> 8) & 255, v & 255);
export const be32 = (v) => bytes((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255);

// Phone networks store digits "swapped": 47 01 is written 74 10. Unused half-bytes hold F.
const TBCD = '0123456789*#abc';

export function readDigits(b, start, end) {
  let out = '';
  for (let i = start; i < end; i++) {
    const low = b[i] & 15;
    const high = b[i] >> 4;
    if (low === 15) break;
    out += TBCD[low];
    if (high === 15) break;
    out += TBCD[high];
  }
  return out;
}

export function writeDigits(digits, filler = 15) {
  const out = new Uint8Array(Math.ceil(digits.length / 2));
  for (let i = 0; i < out.length; i++) {
    const low = TBCD.indexOf(digits[i * 2]);
    const high = i * 2 + 1 < digits.length ? TBCD.indexOf(digits[i * 2 + 1]) : filler;
    if (low < 0 || high < 0) throw new DecodeError(`cannot write "${digits}" as digits`);
    out[i] = low | (high << 4);
  }
  return out;
}

export function ascii(b, start = 0, end = b.length) {
  let out = '';
  for (let i = start; i < end; i++) out += String.fromCharCode(b[i]);
  return out;
}

export function fromAscii(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 255;
  return out;
}
