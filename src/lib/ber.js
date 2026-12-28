// ASN.1 BER: the tag-length-value format that carries every TCAP and MAP message.
//
// Most decoders quietly accept odd but legal spellings of the same value. PhreakWatch
// accepts them too, but writes them down in `notes`, because attackers use odd spellings to
// hide a field from a firewall. (Enea described this trick in the wild in July 2025: the tag
// 80 written as 9F 00, so that the firewall never saw the IMSI.)

import { BoundedMap } from './bounded.js';
import { DecodeError, bytes, concat, toHex } from './bytes.js';

const CLASS = 0x100000;
export const universal = (tag) => tag;
export const application = (tag) => CLASS + tag;
export const context = (tag) => CLASS * 2 + tag;
export const isContext = (key) => Math.floor(key / CLASS) === 2;

const MAX_DEPTH = 24;

/**
 * Read one element. Returns { key, constructed, at, body, end, next }:
 * `at` is where the tag starts, `body`..`end` is the value, `next` is the following element.
 */
export function readElement(b, at, limit, notes, depth = 0) {
  if (depth > MAX_DEPTH) throw new DecodeError('nested too deeply', at);
  if (at >= limit) throw new DecodeError('message ends where a tag should be', at);
  const first = b[at];
  let p = at + 1;
  let tag = first & 31;

  if (tag === 31) {
    // Long form, meant for tag numbers of 31 and up. No MAP message needs it.
    const start = p;
    let more = true;
    tag = 0;
    while (more) {
      if (p >= limit) throw new DecodeError('message ends inside a tag', at);
      if (p - start >= 3) throw new DecodeError('tag is too long', at);
      more = (b[p] & 128) !== 0;
      tag = tag * 128 + (b[p] & 127);
      p++;
    }
    if (tag < 31 || b[start] === 128) {
      const usual = tag < 31 ? toHex([(first & 0xe0) | tag]).toUpperCase() : '';
      notes?.push({ code: 'long-tag', at, size: p - at, tag, wire: toHex(b.subarray(at, p), ' ').toUpperCase(), usual });
    }
  }

  if (p >= limit) throw new DecodeError('message ends where a length should be', at);
  const constructed = (first & 32) !== 0;
  const key = (first >> 6) * CLASS + tag;
  const lengthAt = p;
  let length = b[p++];

  if (length === 128) {
    if (!constructed) throw new DecodeError('open-ended length on a simple value', at);
    let q = p;
    while (!(b[q] === 0 && b[q + 1] === 0)) {
      if (q + 2 > limit) throw new DecodeError('open-ended value never ends', at);
      q = readElement(b, q, limit, null, depth + 1).next;
    }
    if (q + 2 > limit) throw new DecodeError('open-ended value never ends', at);
    return { key, constructed, at, body: p, end: q, next: q + 2 };
  }

  if (length > 128) {
    const count = length & 127;
    if (count > 4 || p + count > limit) throw new DecodeError('length field is broken', at);
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + b[p++];
    if (length < 128 || b[lengthAt + 1] === 0) {
      notes?.push({ code: 'long-length', at, size: p - at });
    }
  }

  const end = p + length;
  if (end > limit) throw new DecodeError('value runs past the end of the message', at);
  return { key, constructed, at, body: p, end, next: end };
}

/** All elements between two offsets. */
export function readAll(b, start, end, notes, depth = 0) {
  const out = [];
  let at = start;
  while (at < end) {
    const element = readElement(b, at, end, notes, depth);
    out.push(element);
    at = element.next;
  }
  return out;
}

export function readInteger(b, start, end) {
  if (end - start < 1 || end - start > 6) throw new DecodeError('integer has a bad size', start);
  let value = b[start] & 128 ? b[start] - 256 : b[start];
  for (let i = start + 1; i < end; i++) value = value * 256 + b[i];
  return value;
}

export function writeInteger(value) {
  const out = [];
  let v = value;
  do {
    out.unshift(v & 255);
    v = Math.floor(v / 256);
  } while (v !== 0 && v !== -1);
  if (value >= 0 && out[0] & 128) out.unshift(0);
  if (value < 0 && !(out[0] & 128)) out.unshift(255);
  return bytes(...out);
}

export function readOid(b, start, end) {
  const parts = [];
  let value = 0;
  for (let i = start; i < end; i++) {
    value = value * 128 + (b[i] & 127);
    if (!(b[i] & 128)) {
      if (parts.length === 0) {
        const top = Math.min(2, Math.floor(value / 40));
        parts.push(top, value - top * 40);
      } else parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

const written = new BoundedMap(200); // the same few names are used all the time

export function writeOid(text) {
  const known = written.get(text);
  if (known) return known;
  const parts = text.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const group = [part & 127];
    for (let v = part >>> 7; v; v >>>= 7) group.unshift((v & 127) | 128);
    out.push(...group);
  }
  const oid = bytes(...out);
  written.set(text, oid);
  return oid;
}

export function lengthBytes(length) {
  if (length < 128) return [length];
  if (length < 256) return [129, length];
  if (length < 65536) return [130, length >> 8, length & 255];
  return [131, length >> 16, (length >> 8) & 255, length & 255];
}

/** `longTag` writes the tag in the odd long form. Only the attack simulator uses it. */
export function writeElement(key, constructed, body, longTag = false) {
  const cls = Math.floor(key / CLASS) << 6;
  const tag = key % CLASS;
  const lead = cls | (constructed ? 32 : 0);
  const head = longTag || tag > 30 ? [lead | 31, tag] : [lead | tag];
  return concat(head, lengthBytes(body.length), body);
}
