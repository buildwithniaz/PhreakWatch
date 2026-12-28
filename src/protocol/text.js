// Text in SMS and USSD: the 7-bit GSM alphabet (3GPP TS 23.038), UCS-2 and plain bytes.

import { bytes, concat, toHex, u16 } from '../lib/bytes.js';

const BASIC = '@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !"#¤%&\'()*+,-./0123456789:;<=>?'
  + '¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà';
const EXTRA = { 10: '\f', 20: '^', 40: '{', 41: '}', 47: '\\', 60: '[', 61: '~', 62: ']', 64: '|', 101: '€' };

/** Eight 7-bit letters are packed into seven bytes. `skip` is the number of leading bits to jump. */
export function readGsm7(b, start, end, letters, skip = 0) {
  let out = '';
  let escaped = false;
  for (let i = 0; i < letters; i++) {
    const bit = skip + i * 7;
    const at = start + (bit >> 3);
    if (at >= end) break;
    const pair = b[at] | ((at + 1 < end ? b[at + 1] : 0) << 8);
    const code = (pair >> (bit & 7)) & 127;
    if (code === 27 && !escaped) escaped = true;
    else {
      out += escaped ? EXTRA[code] ?? BASIC[code] : BASIC[code];
      escaped = false;
    }
  }
  return out;
}

const CODES = new Map([
  ...Object.entries(EXTRA).map(([code, letter]) => [letter, [27, +code]]),
  ...[...BASIC].map((letter, code) => [letter, [code]]).reverse(),
]);

export function writeGsm7(text) {
  const codes = [];
  for (const letter of text) codes.push(...(CODES.get(letter) ?? [0]));
  const out = new Uint8Array(Math.ceil((codes.length * 7) / 8));
  codes.forEach((code, i) => {
    const bit = i * 7;
    const at = bit >> 3;
    out[at] |= (code << (bit & 7)) & 255;
    if ((bit & 7) > 1) out[at + 1] |= code >> (8 - (bit & 7));
  });
  return { data: out, letters: codes.length };
}

export function readUcs2(b, start, end) {
  let out = '';
  for (let i = start; i + 1 < end; i += 2) out += String.fromCharCode(u16(b, i));
  return out;
}

/** Which alphabet a data coding scheme stands for: 'gsm7', 'ucs2' or 'data'. */
export function alphabet(dcs) {
  const group = dcs >> 4;
  if (group < 8) return ['gsm7', 'data', 'ucs2', 'gsm7'][(dcs >> 2) & 3];
  if (group === 14) return 'ucs2';
  if (group === 15) return dcs & 4 ? 'data' : 'gsm7';
  return 'gsm7';
}

export function readUssd(b, coding) {
  const dcs = parseInt(coding, 16);
  const kind = dcs === 0x11 ? 'ucs2' : dcs >> 4 === 4 || dcs >> 4 === 5 ? alphabet(dcs) : 'gsm7';
  if (kind === 'ucs2') return readUcs2(b, 0, b.length);
  if (kind === 'data') return toHex(b);
  return readGsm7(b, 0, b.length, Math.floor((b.length * 8) / 7)).replace(/[\r@]$/, '');
}

export function writeUssd(text) {
  // Seven spare bits at the end would read as "@", so the standard fills them with a return.
  const letters = writeGsm7(text).letters;
  return { coding: '0f', text: writeGsm7(letters % 8 === 7 ? `${text}\r` : text).data };
}

export const writeUcs2 = (text) => concat(...Array.from({ length: text.length }, (_, i) => bytes(text.charCodeAt(i) >> 8, text.charCodeAt(i) & 255)));

/** The body of a text in the smallest alphabet that has all its letters: { coding, data, letters }. */
export function writeText(text) {
  if ([...text].every((letter) => CODES.has(letter))) return { coding: 0, ...writeGsm7(text) };
  const data = writeUcs2(text);
  return { coding: 8, data, letters: data.length }; // counted in bytes here
}
