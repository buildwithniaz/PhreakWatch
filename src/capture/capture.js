// Reads .pcap and .pcapng captures piece by piece, so a live tcpdump pipe and a 10 GB file
// work the same way. Writes .pcapng with a comment on each packet, which Wireshark shows.

import { concat } from '../lib/bytes.js';

const MAX_PACKET = 1 << 20;
const PAD = (n) => (n + 3) & ~3;

export class CaptureError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CaptureError';
  }
}

/** Packets look like { n, time, link, data, full, cut }: `full` is the length on the wire, `cut` says that a part is missing. */
export class CaptureReader {
  #rest = new Uint8Array(0);
  #kind = '';
  #little = true;
  #links = []; // one { link, unit, offset } per capture interface
  #count = 0;

  /** Add the next piece of the capture. Returns the packets that are now complete. */
  push(chunk) {
    const b = this.#rest.length ? concat(this.#rest, chunk) : chunk;
    const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const packets = [];
    let at = 0;
    if (!this.#kind) {
      if (b.length < 24) {
        this.#rest = b.slice();
        return packets;
      }
      at = this.#start(view);
    }
    const step = this.#kind === 'pcap' ? this.#record : this.#block;
    for (;;) {
      const next = step.call(this, b, view, at, packets);
      if (next < 0) break;
      at = next;
    }
    this.#rest = b.slice(at);
    return packets;
  }

  /** Call at the end of the file. Returns how many bytes were left over (a cut-off packet). */
  end() {
    if (!this.#kind) throw new CaptureError('This is not a pcap or pcapng capture file.');
    return this.#rest.length;
  }

  #start(view) {
    const magic = view.getUint32(0);
    if (magic === 0x0a0d0d0a) {
      this.#kind = 'pcapng';
      return 0;
    }
    const kinds = {
      0xa1b2c3d4: [false, 1e6], 0xd4c3b2a1: [true, 1e6], 0xa1b23c4d: [false, 1e9], 0x4d3cb2a1: [true, 1e9],
    };
    if (!kinds[magic]) throw new CaptureError('This is not a pcap or pcapng capture file.');
    const [little, unit] = kinds[magic];
    this.#kind = 'pcap';
    this.#little = little;
    this.#links = [{ link: view.getUint32(20, little) & 0xffff, unit, offset: 0 }];
    return 24;
  }

  #record(b, view, at, packets) {
    if (at + 16 > b.length) return -1;
    const size = view.getUint32(at + 8, this.#little);
    if (size > MAX_PACKET) throw new CaptureError('The capture file is damaged (impossible packet size).');
    if (at + 16 + size > b.length) return -1;
    const [{ link, unit }] = this.#links;
    const time = view.getUint32(at, this.#little) + view.getUint32(at + 4, this.#little) / unit;
    packets.push({
      n: ++this.#count, time, link, data: b.slice(at + 16, at + 16 + size),
      full: view.getUint32(at + 12, this.#little), cut: view.getUint32(at + 12, this.#little) > size,
    });
    return at + 16 + size;
  }

  #block(b, view, at, packets) {
    if (at + 12 > b.length) return -1;
    if (view.getUint32(at) === 0x0a0d0d0a) {
      // A new section: byte order and interfaces start again.
      this.#little = view.getUint32(at + 8) === 0x4d3c2b1a;
      this.#links = [];
    }
    const little = this.#little;
    const type = view.getUint32(at, little);
    const size = view.getUint32(at + 4, little);
    if (size < 12 || size % 4 || size > MAX_PACKET * 16) {
      throw new CaptureError('The capture file is damaged (impossible block size).');
    }
    if (at + size > b.length) return -1;
    const body = at + 8;
    const end = at + size - 4;

    if (type === 1 && end - body >= 8) {
      const face = { link: view.getUint16(body, little), unit: 1e6, offset: 0 };
      eachOption(view, body + 8, end, little, (code, from, length) => {
        if (code === 9 && length >= 1) {
          const v = b[from];
          face.unit = v & 128 ? 2 ** (v & 127) : 10 ** v;
        }
        if (code === 14 && length === 8) face.offset = Number(view.getBigInt64(from, little));
      });
      this.#links.push(face);
    } else if ((type === 6 || type === 2) && end - body >= 20) {
      const face = this.#links[type === 6 ? view.getUint32(body, little) : view.getUint16(body, little)];
      const length = view.getUint32(body + 12, little);
      if (!face || body + 20 + length > end) throw new CaptureError('The capture file is damaged (bad packet block).');
      const ticks = view.getUint32(body + 4, little) * 2 ** 32 + view.getUint32(body + 8, little);
      const packet = {
        n: ++this.#count, time: ticks / face.unit + face.offset, link: face.link,
        data: b.slice(body + 20, body + 20 + length), full: view.getUint32(body + 16, little), cut: view.getUint32(body + 16, little) > length,
      };
      eachOption(view, body + 20 + PAD(length), end, little, (code, from, size_) => {
        if (code === 1) packet.comment = new TextDecoder().decode(b.subarray(from, from + size_));
      });
      packets.push(packet);
    } else if (type === 3 && end - body >= 4 && this.#links[0]) {
      const length = Math.min(view.getUint32(body, little), end - body - 4);
      packets.push({
        n: ++this.#count, time: 0, link: this.#links[0].link, data: b.slice(body + 4, body + 4 + length), cut: false,
      });
    }
    return at + size;
  }
}

function eachOption(view, start, end, little, visit) {
  let at = start;
  while (at + 4 <= end) {
    const code = view.getUint16(at, little);
    const length = view.getUint16(at + 2, little);
    if (code === 0 || at + 4 + length > end) return;
    visit(code, at + 4, length);
    at += 4 + PAD(length);
  }
}

/** Read a whole capture that is already in memory. */
export function readCapture(bytes) {
  const reader = new CaptureReader();
  const packets = reader.push(bytes);
  reader.end();
  return packets;
}

/** packets: [{ time, data, link, comment }]. `link` is the kind of capture, 1 (the default) is Ethernet. */
export function writeCapture(packets, { program = 'PhreakWatch' } = {}) {
  const text = new TextEncoder();
  const links = [...new Set(packets.map((p) => p.link ?? 1))];
  if (!links.length) links.push(1);
  const parts = [
    block(0x0a0d0d0a, [u32le(0x1a2b3c4d), u16le(1), u16le(0), u32le(0xffffffff), u32le(0xffffffff), option(4, text.encode(program)), u32le(0)]),
    ...links.map((link) => block(1, [u16le(link), u16le(0), u32le(0)])),
  ];
  for (const p of packets) {
    const ticks = Math.round(p.time * 1e6);
    const padding = new Uint8Array(PAD(p.data.length) - p.data.length);
    const body = [
      u32le(links.indexOf(p.link ?? 1)), u32le(Math.floor(ticks / 2 ** 32)), u32le(ticks % 2 ** 32), u32le(p.data.length), u32le(p.full ?? p.data.length),
      p.data, padding,
    ];
    if (p.comment) body.push(option(1, text.encode(p.comment.slice(0, 20000))), u32le(0));
    parts.push(block(6, body));
  }
  return concat(...parts);
}

const u16le = (v) => Uint8Array.of(v & 255, (v >> 8) & 255);
const u32le = (v) => Uint8Array.of(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255);
const option = (code, value) => concat(u16le(code), u16le(value.length), value, new Uint8Array(PAD(value.length) - value.length));

function block(type, body) {
  const content = concat(...body);
  const size = u32le(content.length + 12);
  return concat(u32le(type), size, content, size);
}
