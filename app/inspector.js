// The packet inspector: the bytes of a message next to what they mean.

import { writeCapture } from '../src/capture/capture.js';
import { toHex } from '../src/lib/bytes.js';
import { inspect } from '../src/protocol/message.js';
import { h, timeOf } from './dom.js';

const MOST = 400;

/** What is said about bytes that normal equipment would write differently. */
const ODD = {
  'long-tag': ({ wire, usual }) => `Unusual: marked with ${wire}${usual ? `, where ${usual} is enough` : ''}.`,
  misplaced: () => 'Unusual: it comes twice or in the wrong place.',
  missing: () => 'Unusual: something is missing here.',
  reserved: () => 'Unusual: the reserved type 3, which phones treat like any other text.',
};

export class Inspector {
  #entries = [];
  #chosen = -1;

  constructor(container) {
    this.list = h('ol', { class: 'messages', 'aria-label': 'Messages of the last attack' });
    this.tree = h('div', { class: 'tree' });
    this.hex = h('div', { class: 'hex', role: 'img' });
    this.place = h('p', { class: 'place-note' });
    this.save = h('button', { type: 'button', onclick: () => this.#download() }, 'Download as .pcapng');
    this.copy = h('button', { type: 'button', onclick: () => this.#copy() }, 'Copy the bytes');
    this.empty = h('p', { class: 'nothing' }, 'Start an attack above. Its messages will appear here.');
    this.body = h('div', { class: 'inspect', hidden: true },
      this.list, h('div', { class: 'meaning' }, this.tree), h('div', { class: 'bytes' }, this.hex, this.place, h('div', { class: 'actions' }, this.copy, this.save)));
    container.replaceChildren(this.empty, this.body);
    for (const kind of ['pointerover', 'focusin']) {
      this.tree.addEventListener(kind, (event) => this.#mark(event.target.closest('[data-at]')));
    }
    this.hex.addEventListener('pointerover', (event) => this.#find(Number(event.target.dataset.i)));
  }

  reset() {
    this.#entries = [];
    this.#chosen = -1;
    this.list.replaceChildren();
    this.body.hidden = true;
    this.empty.hidden = false;
  }

  /** entry: { packet, title, from, to, look } */
  add(entry) {
    if (this.#entries.length >= MOST) return;
    const i = this.#entries.push(entry) - 1;
    this.list.append(h('li', null, h('button', { type: 'button', class: `is-${entry.look}`, onclick: () => this.choose(i) },
      h('time', null, timeOf(entry.packet.time)), h('span', null, h('b', null, entry.title), ` ${entry.from} to ${entry.to}`), entry.look === 'stopped' && h('em', null, 'Stopped'))));
    this.body.hidden = false;
    this.empty.hidden = true;
    if (i === 0) this.choose(0);
  }

  /** Show the most interesting message once the attack is over. */
  settle() {
    const i = this.#entries.findIndex((entry) => entry.look === 'stopped');
    const j = i >= 0 ? i : this.#entries.findIndex((entry) => entry.suspicious);
    if (this.#chosen === 0 && j > 0) this.choose(j);
  }

  choose(i) {
    const { packet } = this.#entries[i];
    this.#chosen = i;
    [...this.list.children].forEach((item, n) => item.firstChild.setAttribute('aria-current', n === i));
    const { tree, messages } = inspect(packet);
    this.odd = messages.flatMap(({ notes }) => notes).filter(({ code }) => ODD[code]);
    this.rows = [];
    this.tree.replaceChildren(...this.#rows(tree, 0));
    this.cells = Array.from(packet.data, (byte, n) => h('span', { 'data-i': n }, toHex([byte])));
    this.hex.replaceChildren(...this.cells);
    this.hex.setAttribute('aria-label', `The ${packet.data.length} bytes of the message`);
    this.tree.parentNode.scrollTop = this.tree.parentNode.scrollHeight;
    // Start with what is odd about the message, or else with what it asks.
    const strange = this.odd.map((note) => this.rows.findLast(({ node }) => note.at >= node.at && note.at < node.end)).filter(Boolean);
    for (const { element } of strange) element.classList.add('odd');
    this.#mark((strange[0] ?? this.rows.find((row) => /^MAP|^Diameter/.test(row.node.name)) ?? this.rows[0])?.element);
  }

  #rows(nodes, depth) {
    return nodes.flatMap((node) => {
      const element = h('button', { type: 'button', class: `row depth-${Math.min(depth, 6)}`, 'data-at': node.at, 'data-end': node.end },
        h('span', null, node.name), node.value !== '' && h('b', null, node.value));
      this.rows.push({ node, element });
      return [element, ...this.#rows(node.kids, depth + 1)];
    });
  }

  #mark(element) {
    if (!element) return;
    const { node } = this.rows.find((row) => row.element === element) ?? {};
    if (!node) return;
    this.marked?.classList.remove('marked');
    element.classList.add('marked');
    this.marked = element;
    this.cells.forEach((cell, i) => cell.classList.toggle('marked', i >= node.at && i < node.end));
    const size = node.end - node.at;
    const odd = this.odd.find((note) => element.classList.contains('odd') && note.at >= node.at && note.at < node.end);
    this.place.textContent = `${node.name}: ${size === 1 ? `byte ${node.at}` : `bytes ${node.at} to ${node.end - 1}`}${odd ? `. ${ODD[odd.code](odd)}` : ''}`;
  }

  /** The smallest part that holds this byte. */
  #find(i) {
    if (Number.isNaN(i)) return;
    const holding = this.rows.filter(({ node }) => i >= node.at && i < node.end);
    if (holding.length) this.#mark(holding.reduce((a, b) => (b.node.end - b.node.at <= a.node.end - a.node.at ? b : a)).element);
  }

  async #copy() {
    await navigator.clipboard.writeText(toHex(this.#entries[this.#chosen].packet.data, ' '));
    this.copy.textContent = 'Copied';
    setTimeout(() => { this.copy.textContent = 'Copy the bytes'; }, 1500);
  }

  #download() {
    const packets = this.#entries.map(({ packet, title, reasons }) => ({ ...packet, comment: [title, ...(reasons ?? [])].join('\n') }));
    const url = URL.createObjectURL(new Blob([writeCapture(packets)], { type: 'application/octet-stream' }));
    h('a', { href: url, download: 'phreakwatch-attack.pcapng' }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }
}
