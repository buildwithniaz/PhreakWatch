// Decoders: values, odd spellings, messages in pieces, and that hostile input does no harm.
// The big comparison with Wireshark is in test/oracle.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { context, readElement, writeElement } from '../src/lib/ber.js';
import { be16, bytes, concat, fromHex, toHex } from '../src/lib/bytes.js';
import { ADDRESS, CELL, IMSI, POSITION, decode, encode, field, opt, sequence } from '../src/lib/schema.js';
import { Decoder, inspect } from '../src/protocol/message.js';
import { readSms, writeSms } from '../src/protocol/sms.js';
import { PPID, SctpWriter, Transport, crc32c } from '../src/protocol/transport.js';
import { Random } from '../src/sim/random.js';
import { playDay } from './helpers/play.js';

const { packets } = playDay({ seed: 21, customers: 60, hours: 12 });
const read = (list) => {
  const decoder = new Decoder();
  return list.flatMap((packet) => decoder.read(packet));
};
const whole = read(packets);

test('BER: a tag in the long form is understood and reported', () => {
  const notes = [];
  const element = readElement(fromHex('9f0003616263'), 0, 6, notes);
  assert.equal(element.key, context(0));
  assert.deepEqual(notes.map((note) => [note.code, note.at]), [['long-tag', 0]]);
});

test('BER: lengths of every size survive writing and reading', () => {
  for (const size of [0, 1, 127, 128, 255, 256, 65535, 65536]) {
    const element = writeElement(context(5), false, new Uint8Array(size));
    const { body, end } = readElement(element, 0, element.length, []);
    assert.deepEqual([end - body, end], [size, element.length]);
  }
});

test('BER: what does not fit is an error, not a wrong value', () => {
  for (const hex of ['', '04', '0405aa', '0484ffffffff00', '9f', '9f80', '9fffffffffffff01']) {
    const data = fromHex(hex);
    assert.throws(() => readElement(data, 0, data.length, []), /./, hex);
  }
});

test('schema: values survive writing and reading', () => {
  const type = sequence(field('imsi', IMSI, { tag: 0 }), opt('msisdn', ADDRESS, 1), field('cell', CELL, { tag: 2 }));
  for (const value of [{ imsi: '470991234567890', msisdn: '+8801712345678', cell: '470-99-1201-4101' }, { imsi: '3101501234567', cell: '310-150-1-2' }]) {
    const data = encode(type, value);
    assert.deepEqual(decode(type, data, readElement(data, 0, data.length, []), { notes: [] }, 'x', undefined, false), value);
  }
});

test('schema: a position is precise to about a hundred metres, everywhere', () => {
  for (const [lat, lon] of [[23.7925, 90.4078], [-33.86, 151.2], [64.1, -21.9], [-54.8, -68.3]]) {
    const back = POSITION.read(POSITION.write({ lat, lon, metres: 500 }), 0, 8);
    assert.ok(Math.abs(back.lat - lat) < 0.001 && Math.abs(back.lon - lon) < 0.001, `${back.lat} ${back.lon}`);
  }
});

test('texts: alphabets, sender names and hidden texts', () => {
  const back = (value, way = 'mt') => readSms(writeSms({ party: '+8801061101203', time: 0, ...value }), way, []);
  assert.equal(back({ text: 'Your code: 1234 {€} [ok]' }).text, 'Your code: 1234 {€} [ok]');
  assert.equal(back({ text: 'আপনার কোড ১২৩৪' }).text, 'আপনার কোড ১২৩৪');
  assert.equal(back({ party: 'MyBank', text: 'x' }).party, 'MyBank');
  assert.equal(back({ text: '', protocol: 0x40 }).silent, true);
  assert.equal(back({ text: 'x' }).silent, false);
  assert.equal(back({ direction: 'mo', text: 'hi' }, 'mo').text, 'hi');
});

test('a day of traffic has requests and answers of both kinds', () => {
  assert.ok(whole.length > 1000);
  assert.deepEqual(whole.filter((m) => m.broken).length, 0);
  assert.deepEqual([...new Set(whole.map((m) => m.proto))].sort(), ['Diameter', 'MAP']);
});

test('messages cut into tiny pieces, repeated and out of order read the same', () => {
  const link = { src: bytes(192, 0, 2, 1), dst: bytes(192, 0, 2, 2), sport: 2905, dport: 2905, tag: 7 };
  const units = packets.slice(0, 40).flatMap((packet) => new Transport().read(packet.data, 1)).filter((unit) => unit.kind === 'm3ua');
  assert.ok(units.length > 10);
  const random = new Random(1);
  const writer = new SctpWriter(link);
  const transport = new Transport();
  for (const unit of units) {
    const message = unit.b.slice(unit.start, unit.end);
    const frames = writer.frames(message, PPID.m3ua, 24);
    const mixed = random.shuffle([...frames, ...frames.slice(0, 2)]);
    const got = mixed.flatMap((frame) => transport.read(frame, 1));
    assert.deepEqual(got.map((u) => toHex(u.b.subarray(u.start, u.end))), [toHex(message)]);
  }
});

test('a second, different copy of a piece does not replace the first', () => {
  const link = { src: bytes(192, 0, 2, 1), dst: bytes(192, 0, 2, 2), sport: 2905, dport: 2905, tag: 7 };
  const [a, b] = new SctpWriter(link).frames(fromHex('01020304aabbccdd'), PPID.m3ua, 4);
  const [fake] = new SctpWriter(link).frames(fromHex('09090909aabbccdd'), PPID.m3ua, 4);
  const transport = new Transport();
  const [unit] = [a, fake, b].flatMap((frame) => transport.read(frame, 1));
  assert.equal(toHex(unit.b.subarray(unit.start, unit.end)), '01020304aabbccdd');
});

test('IP fragments are put together, also behind VLAN tags and in "any" captures', () => {
  const { data } = packets.find((packet) => packet.data.length > 150);
  const [expected] = read([{ n: 1, time: 0, link: 1, data }]);
  const ip = data.slice(14);
  const part = (from, to, more) => {
    const out = concat(ip.subarray(0, 20), ip.subarray(20 + from, 20 + to));
    out.set(be16(out.length), 2);
    out.set(be16((more ? 0x2000 : 0) | (from / 8)), 6);
    return out;
  };
  const pieces = [part(64, ip.length - 20, false), part(0, 64, true)];
  const vlan = (packet) => concat(data.subarray(0, 12), fromHex('810000640800'), packet);
  const cooked = (packet) => concat(new Uint8Array(14), fromHex('0800'), packet);
  for (const [link, wrap] of [[1, vlan], [113, cooked], [101, (packet) => packet]]) {
    const [message, ...more] = read(pieces.map((piece, i) => ({ n: i + 1, time: 0, link, data: wrap(piece) })));
    assert.equal(more.length, 0);
    assert.deepEqual([message.from, message.parts], [expected.from, expected.parts]);
  }
});

test('Diameter over TCP is read across segment borders', () => {
  const messages = packets.flatMap((packet) => new Transport().read(packet.data, 1)).filter((unit) => unit.kind === 'diameter').slice(0, 6).map((unit) => unit.b.slice(unit.start, unit.end));
  assert.equal(messages.length, 6);
  const stream = concat(...messages);
  const tcp = (seq, data) => {
    const header = new Uint8Array(40);
    const view = new DataView(header.buffer);
    header.set([0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    view.setUint16(2, 40 + data.length);
    view.setUint16(20, 40000);
    view.setUint16(22, 3868);
    view.setUint32(24, seq);
    header[32] = 0x50;
    return concat(header, data);
  };
  const segments = [];
  for (let at = 0; at < stream.length; at += 100) segments.push(tcp(1000 + at, stream.subarray(at, at + 100)));
  [segments[1], segments[2]] = [segments[2], segments[1]]; // one overtakes the other
  segments.splice(4, 0, segments[3]); // and one is sent twice
  const transport = new Transport();
  const got = segments.flatMap((segment) => transport.read(segment, 101)).map((unit) => toHex(unit.b.subarray(unit.start, unit.end)));
  assert.deepEqual(got, messages.map((message) => toHex(message)));
});

test('missing packets are counted', () => {
  const kept = packets.slice(0, 1000).filter((_, i) => i % 100 !== 50);
  const { missing } = read(kept).at(-1);
  assert.ok(missing >= 8 && missing <= 10, `${missing}`); // the last one of a connection leaves no gap
  assert.equal(read(packets.slice(0, 1000)).at(-1).missing, 0);
  // Tools that convert captures give every packet the same number: then nobody can tell.
  const same = packets.slice(0, 50).map((packet) => {
    const data = packet.data.slice();
    data.set([0, 0, 0, 0], 14 + 20 + 12 + 4);
    return { ...packet, data };
  });
  assert.equal(read(same).at(-1).missing, undefined);
});

test('checksums are right', () => {
  assert.equal(crc32c(new TextEncoder().encode('123456789')), 0xe3069283); // the check value of CRC-32C
});

test('the tree of a packet stays inside the packet, and children inside their parents', () => {
  let nodes = 0;
  const walk = (list, from, to, name) => {
    for (const node of list) {
      assert.ok(node.at >= from && node.end <= to && node.at <= node.end, `${node.name} (${node.at} to ${node.end}) in ${name} (${from} to ${to})`);
      nodes++;
      walk(node.kids, node.at, node.end, node.name);
    }
  };
  for (const packet of packets.slice(0, 600)) walk(inspect(packet).tree, 0, packet.data.length, 'the packet');
  assert.ok(nodes > 10000);
});

test('damaged packets never crash the decoder', () => {
  const random = new Random(99);
  const decoder = new Decoder();
  let messages = 0;
  for (let i = 0; i < 20000; i++) {
    const { data, link } = packets[random.int(0, packets.length - 1)];
    const copy = data.slice(0, random.chance(0.3) ? random.int(1, data.length) : data.length);
    // Leave the outer layers alone most of the time, so that the damage reaches the inner ones.
    const from = Math.min(copy.length - 1, random.chance(0.9) ? 62 : 0);
    for (let k = random.int(1, 4); k > 0; k--) copy[random.int(from, copy.length - 1)] = random.int(0, 255);
    messages += decoder.read({ n: i, time: i, link, data: copy }).length;
  }
  assert.ok(messages > 5000, `${messages}`);
});
