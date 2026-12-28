// From a captured frame to whole signalling messages:
// Ethernet / Linux "any" / raw IP -> IPv4 or IPv6 -> SCTP (or TCP for Diameter) -> message.
//
// Messages can be cut into pieces at two levels (IP fragments and SCTP fragments) and SCTP sends
// a piece again when it gets lost. An intrusion detector that skips this is easy to fool, so both
// levels are put back together here and repeated pieces are dropped.

import { be16, be32, bytes, concat, toHex, u16, u32 } from '../lib/bytes.js';
import { BoundedMap } from '../lib/bounded.js';
import { branch } from '../lib/tree.js';

/** What travels inside SCTP, by payload protocol id, with the well-known port as a fallback. */
const BY_PPID = { 2: 'm2ua', 3: 'm3ua', 5: 'm2pa', 46: 'diameter', 47: 'diameter' };
const BY_PORT = { 2904: 'm2ua', 2905: 'm3ua', 3565: 'm2pa', 3868: 'diameter' };
export const PPID = { m3ua: 3, diameter: 46 };

const MAX_MESSAGE = 65536;

export class Transport {
  #ipParts = new BoundedMap(1024);
  #sctp = new BoundedMap(4096);
  #tcp = new BoundedMap(1024);
  /** Chunks that are missing from the capture so far. Only known when `numbered` is true. */
  missing = 0;
  numbered = false;

  /**
   * One captured frame in, finished messages out: [{ kind, b, start, end, src, dst }].
   * `whole` is false when the message was put together from several frames.
   */
  read(frame, link, tree) {
    const out = [];
    const b = frame;
    switch (link) {
      case 1: this.#ethernet(b, out, tree); break;
      case 113: this.#cooked(b, 16, out, tree); break;
      case 276: this.#cooked(b, 20, out, tree); break;
      case 0: case 108: this.#ip(b, 4, out, tree); break;
      case 12: case 14: case 101: case 228: case 229: this.#ip(b, 0, out, tree); break;
      case 248: this.#readSctp({ b, start: 0, end: b.length, src: '', dst: '', whole: true }, out, tree); break;
      case 139: this.#mtp2(b, 4, out, tree); break;
      case 140: this.#mtp2(b, 0, out, tree); break;
      case 141: out.push({ kind: 'mtp3', b, start: 0, end: b.length, src: '', dst: '', whole: true }); break;
      case 142: out.push({ kind: 'sccp', b, start: 0, end: b.length, src: '', dst: '', whole: true }); break;
      default:
    }
    return out;
  }

  #ethernet(b, out, tree) {
    let at = 12;
    if (b.length < 14) return;
    while ((u16(b, at) === 0x8100 || u16(b, at) === 0x88a8 || u16(b, at) === 0x9100) && at + 6 <= b.length) at += 4;
    const type = u16(b, at);
    branch(tree, 'Ethernet', 0, at + 2, `${toHex(b.subarray(6, 12), ':')} to ${toHex(b.subarray(0, 6), ':')}`);
    if (type === 0x0800 || type === 0x86dd) this.#ip(b, at + 2, out, tree);
  }

  /** What tcpdump writes for `-i any`. */
  #cooked(b, size, out, tree) {
    branch(tree, 'Linux cooked capture', 0, size);
    this.#ip(b, size, out, tree);
  }

  #mtp2(b, start, out, tree) {
    // Skip the frame when it only keeps the link alive (length indicator below 3).
    if (b.length < start + 4 || (b[start + 2] & 63) < 3) return;
    branch(tree, 'MTP2', start, start + 3);
    out.push({ kind: 'mtp3', b, start: start + 3, end: b.length, src: '', dst: '', whole: true });
  }

  #ip(b, start, out, tree) {
    if (start + 20 > b.length) return;
    if (b[start] >> 4 === 4) this.#ipv4(b, start, out, tree);
    else if (b[start] >> 4 === 6) this.#ipv6(b, start, out, tree);
  }

  #ipv4(b, start, out, tree) {
    const header = (b[start] & 15) * 4;
    // Some capture cards leave the total length at 0: then trust the frame size.
    const end = Math.min(b.length, start + (u16(b, start + 2) || b.length - start));
    if (header < 20 || start + header > end) return;
    const src = Array.from(b.subarray(start + 12, start + 16)).join('.');
    const dst = Array.from(b.subarray(start + 16, start + 20)).join('.');
    branch(tree, 'IPv4', start, start + header, `${src} to ${dst}`);
    const part = { b, start: start + header, end, src, dst, whole: true };
    const flags = u16(b, start + 6);
    this.#datagram(part, b[start + 9], (flags & 0x1fff) * 8, (flags & 0x2000) !== 0, u16(b, start + 4), out, tree);
  }

  #ipv6(b, start, out, tree) {
    if (start + 40 > b.length) return;
    const end = Math.min(b.length, start + 40 + u16(b, start + 4));
    const src = ipv6Text(b, start + 8);
    const dst = ipv6Text(b, start + 24);
    branch(tree, 'IPv6', start, start + 40, `${src} to ${dst}`);
    let next = b[start + 6];
    let at = start + 40;
    let offset = 0;
    let more = false;
    let id = 0;
    while ((next === 0 || next === 43 || next === 44 || next === 60) && at + 8 <= end) {
      const size = next === 44 ? 8 : (b[at + 1] + 1) * 8;
      if (next === 44) {
        offset = u16(b, at + 2) & 0xfff8;
        more = (b[at + 3] & 1) !== 0;
        id = u32(b, at + 4);
      }
      next = b[at];
      at += size;
    }
    if (at < end) this.#datagram({ b, start: at, end, src, dst, whole: true }, next, offset, more, id, out, tree);
  }

  #datagram(part, protocol, offset, more, id, out, tree) {
    if (protocol !== 132 && protocol !== 6) return;
    let whole = part;
    if (offset || more) {
      whole = this.#joinIp(part, `${part.src}>${part.dst}/${id}/${protocol}`, offset, more);
      if (!whole) return;
    }
    if (protocol === 132) this.#readSctp(whole, out, whole.whole ? tree : undefined);
    else this.#readTcp(whole, out, whole.whole ? tree : undefined);
  }

  #joinIp(part, key, offset, more) {
    const known = this.#ipParts.get(key) ?? { pieces: new Map(), size: -1 };
    const data = part.b.slice(part.start, part.end);
    if (offset + data.length > MAX_MESSAGE) return null;
    // First copy wins. A second, different copy of the same piece is a known evasion trick.
    if (!known.pieces.has(offset)) known.pieces.set(offset, data);
    if (!more) known.size = offset + data.length;
    this.#ipParts.set(key, known);
    if (known.size < 0) return null;
    const all = new Uint8Array(known.size);
    let at = 0;
    while (at < known.size) {
      const piece = known.pieces.get(at);
      if (!piece?.length || at + piece.length > known.size) return null;
      all.set(piece, at);
      at += piece.length;
    }
    this.#ipParts.delete(key);
    return { ...part, b: all, start: 0, end: all.length, whole: false };
  }

  #readSctp({ b, start, end, src, dst, whole }, out, tree) {
    if (start + 12 > end) return;
    const ports = [u16(b, start), u16(b, start + 2)];
    // The tag is chosen at random per connection and direction. It stays the same when a
    // connection uses several addresses, so it is a better key than the addresses.
    const key = `${ports}/${u32(b, start + 4)}`;
    const kids = branch(tree, 'SCTP', start, end, `port ${ports[0]} to ${ports[1]}`);
    let at = start + 12;
    while (at + 4 <= end) {
      const type = b[at];
      const flags = b[at + 1];
      const size = u16(b, at + 2);
      if (size < 4 || at + size > end) return;
      if (type === 0 && size > 16) {
        const piece = {
          b, start: at + 16, end: at + size, tsn: u32(b, at + 4), first: (flags & 2) !== 0, last: (flags & 1) !== 0,
          ppid: u32(b, at + 12),
        };
        const done = this.#joinSctp(key, piece);
        if (done) {
          const kind = BY_PPID[done.ppid] ?? BY_PORT[ports[0]] ?? BY_PORT[ports[1]];
          if (kind) out.push({ kind, b: done.b, start: done.start, end: done.end, src, dst, whole: whole && done.b === b });
        }
        branch(kids, 'Data chunk', at, at + 16, `number ${piece.tsn}`);
      }
      at += (size + 3) & ~3;
    }
  }

  #joinSctp(key, piece) {
    let link = this.#sctp.get(key);
    if (!link) {
      link = { seen: new BoundedMap(4096), parts: new BoundedMap(256) };
      this.#sctp.set(key, link);
    }
    // The same number with the same content was sent again or captured twice. The same number
    // with other content is kept: converted captures number every packet 0.
    const print = crc32c(piece.b.subarray(piece.start, piece.end));
    if (link.seen.get(piece.tsn) === print) return null;
    this.#count(link, piece.tsn);
    link.seen.set(piece.tsn, print);
    if (piece.first && piece.last) return piece;

    // First copy wins, as at the receiver. Otherwise a second, harmless copy could hide the first.
    if (!link.parts.has(piece.tsn)) link.parts.set(piece.tsn, piece);
    const back = (n) => (n - 1) >>> 0;
    const forward = (n) => (n + 1) >>> 0;
    let from = piece.tsn;
    while (!link.parts.get(from).first) {
      from = back(from);
      if (!link.parts.has(from)) return null;
    }
    const chain = [];
    for (let tsn = from; ; tsn = forward(tsn)) {
      const p = link.parts.get(tsn);
      if (!p) return null;
      chain.push(p);
      if (p.last) break;
    }
    const all = concat(...chain.map((p) => p.b.subarray(p.start, p.end)));
    for (let tsn = from, i = 0; i < chain.length; i++, tsn = forward(tsn)) link.parts.delete(tsn);
    return { b: all, start: 0, end: all.length, ppid: chain[0].ppid };
  }

  /** Chunks are numbered one by one, so a jump shows how many are missing from the capture. */
  #count(link, tsn) {
    const ahead = link.next === undefined ? 0 : (tsn - link.next) | 0;
    if (ahead < 0) {
      if (ahead > -100 && !link.seen.has(tsn) && this.missing) this.missing--; // it only came late
      return;
    }
    if (link.next !== undefined) this.numbered = true; // converted captures have the same number everywhere
    if (ahead < 5000) this.missing += ahead;
    link.next = (tsn + 1) >>> 0;
  }

  /** Diameter may also use TCP. Pieces are put in order and cut into messages by their length. */
  #readTcp({ b, start, end, src, dst }, out, tree) {
    if (start + 20 > end) return;
    const ports = [u16(b, start), u16(b, start + 2)];
    if (ports[0] !== 3868 && ports[1] !== 3868) return;
    const seq = u32(b, start + 4);
    const from = start + (b[start + 12] >> 4) * 4;
    const starting = (b[start + 13] & 2) !== 0;
    branch(tree, 'TCP', start, Math.min(from, end), `port ${ports[0]} to ${ports[1]}`);
    const key = `${src}:${ports[0]}>${dst}:${ports[1]}`;
    if (starting) {
      this.#tcp.set(key, { next: (seq + 1) >>> 0, rest: new Uint8Array(0), early: new BoundedMap(64) });
      return;
    }
    if (from >= end) return;
    const flow = this.#tcp.get(key) ?? { next: seq, rest: new Uint8Array(0), early: new BoundedMap(64) };
    this.#tcp.set(key, flow);
    flow.early.set(seq, b.slice(from, end));
    for (let moved = true; moved;) {
      moved = false;
      for (const [at, data] of flow.early) {
        const overlap = (flow.next - at) | 0;
        if (overlap < 0) continue;
        flow.early.delete(at);
        if (overlap < data.length) {
          flow.rest = concat(flow.rest, data.subarray(overlap));
          flow.next = (flow.next + data.length - overlap) >>> 0;
          moved = true;
        }
      }
    }
    while (flow.rest.length >= 20) {
      const size = (flow.rest[1] << 16) | (flow.rest[2] << 8) | flow.rest[3];
      if (flow.rest[0] !== 1 || size < 20) {
        flow.rest = new Uint8Array(0); // lost our place: wait for the next clean segment
        break;
      }
      if (flow.rest.length < size) break;
      const message = flow.rest.slice(0, size);
      out.push({ kind: 'diameter', b: message, start: 0, end: size, src, dst, whole: false });
      flow.rest = flow.rest.subarray(size);
    }
  }
}

function ipv6Text(b, at) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(u16(b, at + i).toString(16));
  return groups.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

// ---- writing ---------------------------------------------------------------------------

const CRC = Uint32Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let i = 0; i < 8; i++) c = c & 1 ? (c >>> 1) ^ 0x82f63b78 : c >>> 1;
  return c >>> 0;
});

export function crc32c(b) {
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function ipChecksum(header) {
  let sum = 0;
  for (let i = 0; i < header.length; i += 2) sum += u16(header, i);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return ~sum & 0xffff;
}

/** Writes the frames of one SCTP connection between two addresses, in both directions. */
export class SctpWriter {
  #tsn;
  #ssn = 0;
  #id = 0;

  constructor({ src, dst, sport, dport, tag, tsn = 1 }) {
    Object.assign(this, { src, dst, sport, dport, tag });
    this.#tsn = tsn;
  }

  /** One message in, one or more Ethernet frames out. Long messages are cut into pieces. */
  frames(data, ppid, maxPiece = 1400) {
    const out = [];
    for (let at = 0; at < data.length; at += maxPiece) {
      const piece = data.subarray(at, at + maxPiece);
      const flags = (at === 0 ? 2 : 0) | (at + maxPiece >= data.length ? 1 : 0);
      const chunk = concat(
        bytes(0, flags), be16(16 + piece.length), be32(this.#tsn), be16(0), be16(this.#ssn), be32(ppid), piece,
        new Uint8Array(-piece.length & 3),
      );
      this.#tsn = (this.#tsn + 1) >>> 0;
      out.push(this.#frame(chunk));
    }
    this.#ssn = (this.#ssn + 1) & 0xffff;
    return out;
  }

  #frame(chunks) {
    const packet = concat(be16(this.sport), be16(this.dport), be32(this.tag), be32(0), chunks);
    const crc = crc32c(packet);
    packet.set([crc & 255, (crc >>> 8) & 255, (crc >>> 16) & 255, crc >>> 24], 8); // little-endian
    this.#id = (this.#id + 1) & 0xffff;
    const ip = concat(
      bytes(0x45, 0), be16(20 + packet.length), be16(this.#id), bytes(0x40, 0, 64, 132, 0, 0), this.src, this.dst,
    );
    ip.set(be16(ipChecksum(ip)), 10);
    // Locally administered hardware addresses built from the IP address.
    return concat(bytes(2, 0), this.dst, bytes(2, 0), this.src, bytes(8, 0), ip, packet);
  }
}
