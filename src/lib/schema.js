// A tiny ASN.1 schema language. Each MAP message is described once, and that one description
// is used three ways: to decode it, to encode it (simulator), and to draw the decoded tree.

import { DecodeError, concat, bytes, readDigits, writeDigits, toHex, fromHex } from './bytes.js';
import {
  context, isContext, universal, readElement, readAll, readInteger, writeInteger, writeElement,
} from './ber.js';

const primitive = (tag, read, write, show = String) => ({ kind: 'primitive', tag, read, write, show });

// ---- simple types ----------------------------------------------------------------------

export const OCTETS = primitive(4, (b, s, e) => b.slice(s, e), (v) => v, (v) => toHex(v));
export const HEX = primitive(4, (b, s, e) => toHex(b.subarray(s, e)), (v) => fromHex(v));
export const BITS = primitive(3, (b, s, e) => toHex(b.subarray(s, e)), (v) => fromHex(v));
export const INTEGER = primitive(2, readInteger, writeInteger);
export const BOOLEAN = primitive(1, (b, s) => b[s] !== 0, (v) => bytes(v ? 255 : 0));
export const NULL = primitive(5, () => true, () => bytes(), () => 'yes');

export const enumerated = (names) =>
  primitive(
    10,
    (b, s, e) => names[readInteger(b, s, e)] ?? readInteger(b, s, e),
    (v) => writeInteger(typeof v === 'number' ? v : names.indexOf(v)),
  );

/** Identity stored in the SIM card: 3 digits country, 2-3 digits operator, then the customer. */
export const IMSI = primitive(
  4,
  (b, s, e) => {
    const digits = readDigits(b, s, e);
    if (!/^\d{5,16}$/.test(digits)) throw new DecodeError('IMSI is not a number', s);
    return digits;
  },
  writeDigits,
);

/** Phone number or network address. "+880..." when it is written in international form. */
export const ADDRESS = primitive(
  4,
  (b, s, e) => {
    if (e - s < 1) throw new DecodeError('empty address', s);
    const international = ((b[s] >> 4) & 7) === 1;
    return (international ? '+' : '') + readDigits(b, s + 1, e);
  },
  (v) => {
    const international = v.startsWith('+');
    return concat(bytes(international ? 0x91 : 0xa1), writeDigits(v.replace('+', '')));
  },
);

const plmnDigits = (b, s) => {
  const mcc = `${b[s] & 15}${b[s] >> 4}${b[s + 1] & 15}`;
  const third = b[s + 1] >> 4;
  return `${mcc}-${b[s + 2] & 15}${b[s + 2] >> 4}${third === 15 ? '' : third}`;
};

export function plmnBytes(mcc, mnc) {
  const third = mnc.length > 2 ? +mnc[2] : 15;
  return bytes(+mcc[0] | (+mcc[1] << 4), +mcc[2] | (third << 4), +mnc[0] | (+mnc[1] << 4));
}

export const readPlmn = plmnDigits;

/** Cell address "470-99-1201-33445": country, operator, area, cell. */
export const CELL = primitive(
  4,
  (b, s, e) => {
    if (e - s !== 7 && e - s !== 5) throw new DecodeError('cell address has a bad size', s);
    const area = `${plmnDigits(b, s)}-${(b[s + 3] << 8) | b[s + 4]}`;
    return e - s === 7 ? `${area}-${(b[s + 5] << 8) | b[s + 6]}` : area;
  },
  (v) => {
    const [mcc, mnc, area, cell] = v.split('-');
    const tail = cell === undefined ? [+area] : [+area, +cell];
    return concat(plmnBytes(mcc, mnc), Uint8Array.from(tail.flatMap((n) => [n >> 8, n & 255])));
  },
);

/** 3GPP TS 23.032 ellipsoid point with an uncertainty circle: latitude and longitude. */
export const POSITION = primitive(
  4,
  (b, s, e) => {
    if (e - s < 7) throw new DecodeError('position has a bad size', s);
    const rawLat = ((b[s + 1] & 127) << 16) | (b[s + 2] << 8) | b[s + 3];
    let rawLon = (b[s + 4] << 16) | (b[s + 5] << 8) | b[s + 6];
    if (rawLon & 0x800000) rawLon -= 0x1000000;
    const lat = ((b[s + 1] & 128 ? -1 : 1) * rawLat * 90) / 2 ** 23;
    const lon = (rawLon * 360) / 2 ** 24;
    const k = e - s > 7 ? b[s + 7] & 127 : 0;
    return { lat: +lat.toFixed(4), lon: +lon.toFixed(4), metres: Math.round(10 * (1.1 ** k - 1)) };
  },
  ({ lat, lon, metres = 0 }) => {
    const rawLat = Math.min(2 ** 23 - 1, Math.floor((Math.abs(lat) * 2 ** 23) / 90));
    const rawLon = Math.floor((lon * 2 ** 24) / 360) & 0xffffff;
    const k = Math.min(127, Math.ceil(Math.log(metres / 10 + 1) / Math.log(1.1)));
    return bytes(
      0x10, (lat < 0 ? 128 : 0) | (rawLat >> 16), (rawLat >> 8) & 255, rawLat & 255,
      rawLon >> 16, (rawLon >> 8) & 255, rawLon & 255, k,
    );
  },
  (v) => `${v.lat}, ${v.lon} (within ${v.metres} m)`,
);

// ---- structures ------------------------------------------------------------------------

/** field('imsi', IMSI, { tag: 0, optional: true }). Without `tag` the type's own tag is used. */
export const field = (name, type, { tag, optional = false } = {}) => ({ name, type, tag, optional });
export const opt = (name, type, tag) => field(name, type, { tag, optional: true });

export const sequence = (...fields) => ({ kind: 'sequence', tag: 16, fields: fields.map(prepare) });
export const listOf = (item) => ({ kind: 'list', tag: 16, item });
/** Exactly one of the named alternatives, told apart by tag. */
export const choice = (...fields) => ({ kind: 'choice', fields: fields.map(prepare) });
/**
 * The same message in several protocol versions, told apart by the outer tag. A version that is a
 * single value ("just the IMSI") comes back as { [name]: value }, so callers see one shape.
 */
export const versions = (...fields) => ({ kind: 'choice', bare: true, fields: fields.map(prepare) });

function prepare(f) {
  const keys = f.tag !== undefined ? [context(f.tag)]
    : f.type.kind === 'choice' ? f.type.fields.flatMap((alt) => alt.keys)
      : [universal(f.type.tag)];
  return { ...f, keys };
}

// ---- decoding --------------------------------------------------------------------------

/**
 * Decode element `el` as `type`.
 * cx.notes collects oddities. If cx.tree is an array, a labelled tree is built for display.
 */
export function decode(type, b, el, cx, name = 'message', tree = cx.tree, tagged = false) {
  const node = tree && { name, at: el.at, end: el.next, value: '', kids: [] };
  if (node) tree.push(node);
  const kids = node?.kids;

  if (type.kind === 'primitive') {
    const value = type.read(b, el.body, el.end);
    if (node) node.value = type.show(value);
    return value;
  }

  if (type.kind === 'choice') {
    // A tagged CHOICE is wrapped in one extra element, an untagged one is not.
    const inner = tagged ? readElement(b, el.body, el.end, cx.notes) : el;
    const alt = type.fields.find((f) => f.keys.includes(inner.key));
    if (!alt) throw new DecodeError(`unexpected element in ${name}`, inner.at);
    if (type.bare) {
      if (node) tree.pop();
      const single = alt.type.kind !== 'sequence';
      const value = decode(alt.type, b, inner, cx, single ? alt.name : name, tree, alt.tag !== undefined);
      return single ? { [alt.name]: value } : value;
    }
    return { [alt.name]: decode(alt.type, b, inner, cx, alt.name, kids, alt.tag !== undefined) };
  }

  if (type.kind === 'list') {
    return readAll(b, el.body, el.end, cx.notes).map((item, i) =>
      decode(type.item, b, item, cx, `item ${i + 1}`, kids));
  }

  const out = {};
  let next = 0;
  for (const item of readAll(b, el.body, el.end, cx.notes)) {
    let i = next;
    while (i < type.fields.length && !type.fields[i].keys.includes(item.key)) i++;
    if (i === type.fields.length) {
      kids?.push({ name: 'other data', at: item.at, end: item.next, value: '', kids: [] });
      // The same field twice, or in the wrong place: two readers may then see two different messages.
      const known = isContext(item.key) && type.fields.find((f) => f.tag !== undefined && f.keys[0] === item.key);
      if (known) cx.notes?.push({ code: 'misplaced', at: item.at, field: known.name });
      continue;
    }
    const f = type.fields[i];
    out[f.name] = decode(f.type, b, item, cx, f.name, kids, f.tag !== undefined);
    next = i + 1;
  }
  for (const f of type.fields) {
    if (!f.optional && out[f.name] === undefined) cx.notes?.push({ code: 'missing', at: el.at, field: f.name });
  }
  return out;
}

// ---- encoding --------------------------------------------------------------------------

/** `longTags` names fields whose tag is written in the odd long form (attack simulator only). */
export function encode(type, value, { tag, longTags, name } = {}) {
  const odd = longTags?.has(name) ?? false;
  if (type.kind === 'choice') {
    // For versions, `$form` picks an older form by name. The first one listed is the newest.
    const wanted = type.bare ? value.$form ?? type.fields[0].name : undefined;
    const alt = type.fields.find((f) => (type.bare ? f.name === wanted : value[f.name] !== undefined));
    if (!alt) throw new DecodeError(`no value given for ${name ?? 'choice'}`);
    const whole = type.bare && alt.type.kind === 'sequence';
    const body = encode(alt.type, whole ? value : value[alt.name], { tag: alt.tag, longTags, name: alt.name });
    return tag === undefined ? body : writeElement(context(tag), true, body, odd);
  }
  const key = tag === undefined ? universal(type.tag) : context(tag);
  if (type.kind === 'primitive') return writeElement(key, false, type.write(value), odd);
  if (type.kind === 'list') {
    return writeElement(key, true, concat(...value.map((v) => encode(type.item, v, { longTags }))), odd);
  }
  const parts = [];
  for (const f of type.fields) {
    if (value[f.name] === undefined) continue;
    parts.push(encode(f.type, value[f.name], { tag: f.tag, longTags, name: f.name }));
  }
  return writeElement(key, true, concat(...parts), odd);
}
