// Capture files: what we write can be read again, and foreign or damaged files are handled.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CaptureError, CaptureReader, readCapture, writeCapture } from '../src/capture/capture.js';

const bytesTo = (n) => Uint8Array.from({ length: n }, (_, i) => i & 255);

/** A classic pcap file with one packet, in either byte order and with either clock. */
function classic({ little, nano, link = 1, data, full = data.length }) {
  const view = new DataView(new ArrayBuffer(40 + data.length));
  view.setUint32(0, nano ? 0xa1b23c4d : 0xa1b2c3d4, little);
  view.setUint16(4, 2, little);
  view.setUint16(6, 4, little);
  view.setUint32(16, 65535, little);
  view.setUint32(20, link, little);
  view.setUint32(24, 1700000000, little);
  view.setUint32(28, nano ? 250000000 : 250000, little);
  view.setUint32(32, data.length, little);
  view.setUint32(36, full, little);
  const file = new Uint8Array(view.buffer);
  file.set(data, 40);
  return file;
}

test('a capture that was written is read back unchanged', () => {
  const packets = [
    { time: 1798488689.123456, data: bytesTo(5), comment: 'one\nsecond line: ঢাকা' },
    { time: 1798488690.5, data: bytesTo(400), link: 142 },
    { time: 1798488691, data: bytesTo(60), full: 1500 },
  ];
  const back = readCapture(writeCapture(packets));
  assert.deepEqual(back.map((p) => [...p.data]), packets.map((p) => [...p.data]));
  assert.deepEqual(back.map((p) => p.time), packets.map((p) => p.time));
  assert.deepEqual(back.map((p) => p.link), [1, 142, 1]);
  assert.deepEqual(back.map((p) => p.cut), [false, false, true]);
  assert.equal(back[0].comment, packets[0].comment);
});

test('it does not matter how a file is cut into pieces', () => {
  const file = writeCapture([1, 2, 3].map((time) => ({ time, data: bytesTo(100 + time), comment: `packet ${time}` })));
  for (const size of [1, 7, 64, 1000]) {
    const reader = new CaptureReader();
    const packets = [];
    for (let i = 0; i < file.length; i += size) packets.push(...reader.push(file.slice(i, i + size)));
    assert.equal(reader.end(), 0);
    assert.deepEqual(packets.map((p) => [p.n, p.time, p.data.length, p.comment]), [[1, 1, 101, 'packet 1'], [2, 2, 102, 'packet 2'], [3, 3, 103, 'packet 3']]);
  }
});

test('classic pcap files are read in both byte orders and with both clocks', () => {
  for (const little of [true, false]) {
    for (const nano of [true, false]) {
      const [packet, ...more] = readCapture(classic({ little, nano, link: 113, data: bytesTo(33), full: 40 }));
      assert.equal(more.length, 0);
      assert.deepEqual([packet.time, packet.link, packet.data.length, packet.cut, packet.full], [1700000000.25, 113, 33, true, 40]);
    }
  }
});

test('a recording that stops in the middle of a packet is used up to there', () => {
  const file = writeCapture([1, 2].map((time) => ({ time, data: bytesTo(100) })));
  const reader = new CaptureReader();
  assert.equal(reader.push(file.slice(0, -20)).length, 1);
  assert.ok(reader.end() > 0);
});

test('other files and damaged files are refused with a clear message', () => {
  assert.throws(() => readCapture(new TextEncoder().encode('This is a letter, not a capture.')), CaptureError);
  assert.throws(() => readCapture(new Uint8Array(3)), /not a pcap/);
  const file = classic({ little: true, nano: false, data: bytesTo(10) });
  new DataView(file.buffer).setUint32(32, 0x7fffffff, true);
  assert.throws(() => readCapture(file), /damaged/);
  const next = writeCapture([{ time: 1, data: bytesTo(10) }]);
  new DataView(next.buffer).setUint32(4, 13, true);
  assert.throws(() => readCapture(next), /damaged/);
});
