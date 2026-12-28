// The picture: a world map, and a magnifier over Bangladesh. The ring of the magnifier is the
// border of the network, and PhreakWatch sits on it. Dashed means that it only watches.

import { calm, s } from './dom.js';
import { AROUND, HOME, RIVERS, WORLD } from './geo.js';
import { HOME_RADIUS, WORLD_SIZE, WORLD_TURN, homePoint, worldPoint } from './projection.js';
import { country } from '../src/lib/geo.js';
import { LEASER, NEAR_LEASER, PARTNERS, STRANGER } from '../src/sim/world.js';

const BANGLADESH = worldPoint(23.7, 90.4);
/** Two ways to lay out the picture: side by side, or with the magnifier below the map. */
const WIDE = { view: [0, 0, 1000, WORLD_SIZE[1]], lens: [824, WORLD_SIZE[1] / 2], zoom: 1.08, text: 10, rim: 'above' };
const TALL = { view: [178, 28, 520, 694], lens: [438, 488], zoom: 1.32, text: 17, rim: 'below' };

/** The machines of the operator, moved apart a little so that they can be told from each other. */
const REGISTER = homePoint(23.92, 89.42);
const CENTRE = homePoint(23.38, 91.02);

const HOSTILE = [LEASER, NEAR_LEASER, STRANGER];
const isHostile = (operator) => HOSTILE.includes(operator);

/** Where names go, so that they do not run into each other: [dx, dy, anchor]. */
const NAME_AT = {
  atlantis: [0, 22, 'middle'], null: [0, 22, 'middle'], nowhere: [-10, 19, 'end'],
  najd: [-6, 3.5, 'end'], dune: [0, 14, 'middle'], ganga: [-5, -6, 'end'], irrawaddy: [-9, -22, 'end'], hibiscus: [-6, 2, 'end'], merlion: [-5, 9.5, 'end'],
};
// The middle of Malaysia lies in the sea and behind the magnifier. Kuala Lumpur does not.
const STANDS_AT = { hibiscus: { lat: 3.1, lon: 101.7 } };
const SWITCH_NAME_AT = { Dhaka: [8, 3.5, 'start'], Mymensingh: [0, -8, 'middle'], Sylhet: [8, 3.5, 'start'], Chattogram: [8, 3.5, 'start'], Khulna: [-8, 3.5, 'end'], Barishal: [0, 13, 'middle'], Rajshahi: [0, -8, 'middle'], Rangpur: [8, 3.5, 'start'] };

export class NetworkMap {
  #flights = new Set();
  #ticking = false;
  #kept = new Map(); // finished attack routes that stay visible
  #person;
  #protect = false;
  #layout = WIDE;

  constructor(container, switches) {
    this.container = container;
    this.switches = switches;
    this.svg = s('svg', { class: 'map', role: 'img', 'aria-label': 'World map with a magnifier over Bangladesh. Messages fly between the attacker and the simulated network.' });
    container.append(this.svg);
    const narrow = matchMedia('(max-width: 760px)');
    const choose = () => {
      this.#layout = narrow.matches ? TALL : WIDE;
      this.#draw();
    };
    narrow.addEventListener('change', choose);
    choose();
  }

  #draw() {
    const { view, lens, zoom, text, rim } = this.#layout;
    const [cx, cy] = lens;
    const ring = HOME_RADIUS * zoom;
    const edge = ring + text * (rim === 'above' ? 0.55 : 1.25); // where the words along the ring stand
    this.#flights.clear();
    this.#kept.clear();
    // Names inside the magnifier are scaled with it, so they are made smaller here.
    const small = (text * 0.94) / zoom;
    this.below = s('g');
    this.above = s('g');
    this.inside = s('g');
    this.ring = s('circle', { class: 'ring', r: ring });
    this.gate = this.#gate();

    const [bx, by] = BANGLADESH;
    const angle = Math.atan2(by - cy, bx - cx);
    const spread = Math.acos(Math.min(1, ring / Math.hypot(bx - cx, by - cy)));
    const touch = [angle - spread, angle + spread].map((a) => [cx + Math.cos(a) * ring, cy + Math.sin(a) * ring]);

    this.places = new Map();
    const places = [...PARTNERS, ...HOSTILE].map((operator) => this.#place(operator, text));
    const points = this.switches.map((node) => this.#switch(node, small));

    this.svg.replaceChildren(
      s('defs', null, s('clipPath', { id: 'in-lens' }, s('circle', { r: HOME_RADIUS }))),
      // The map goes on at both sides, for screens that show more than one turn of the earth.
      s('g', { class: 'land' }, [-1, 0, 1].map((turn) => s('path', { d: WORLD, transform: `translate(${(turn * WORLD_TURN).toFixed(1)})` }))),
      s('path', { class: 'beam', d: `M${bx} ${by}L${touch[0].join(' ')}A${ring} ${ring} 0 0 ${angle > 0 ? 0 : 1} ${touch[1].join(' ')}Z` }),
      s('path', { class: 'beam-edge', d: `M${touch[0].join(' ')}L${bx} ${by}L${touch[1].join(' ')}` }),
      s('circle', { class: 'home-dot', cx: bx, cy: by, r: text * 0.42 }),
      this.below, ...places,
      s('g', { transform: `translate(${cx} ${cy})` },
        s('g', { transform: `scale(${zoom})`, 'clip-path': 'url(#in-lens)' },
          s('circle', { class: 'sea', r: HOME_RADIUS }),
          s('path', { class: 'around', d: AROUND }), s('path', { class: 'home', d: HOME }), s('path', { class: 'river', d: RIVERS }),
          this.inside, ...points, this.#machine('Customer register', REGISTER, small, [-8, 3.5, 'end']), this.#machine('Text centre', CENTRE, small, [8, 3.5, 'start'])),
        this.ring,
        s('path', { id: 'rim', d: `M${-edge} 0A${edge} ${edge} 0 0 ${rim === 'above' ? 1 : 0} ${edge} 0`, fill: 'none' }),
        s('text', { class: 'rim-name' }, this.rimName = s('textPath', { href: '#rim', startOffset: '50%', 'text-anchor': 'middle' }))),
      this.above,
    );
    this.svg.setAttribute('viewBox', view.join(' '));
    this.svg.style.setProperty('--text', `${text}px`);
    this.container.classList.toggle('tall', this.#layout === TALL);
    this.protect = this.#protect;
    if (this.#person) this.person(this.#person);
  }

  /** Where messages enter the magnifier: the side that faces the map. */
  #gate() {
    const { lens: [cx, cy], zoom } = this.#layout;
    const [bx, by] = BANGLADESH;
    const length = Math.hypot(bx - cx, by - cy);
    return [cx + ((bx - cx) / length) * HOME_RADIUS * zoom, cy + ((by - cy) / length) * HOME_RADIUS * zoom];
  }

  #place(operator, text) {
    const { lat, lon } = STANDS_AT[operator.id] ?? country(operator.country);
    const [x, y] = worldPoint(lat, lon);
    const hostile = isHostile(operator);
    const [dx, dy, anchor] = NAME_AT[operator.id] ?? [0, -9, 'middle'];
    const k = text / 10;
    const group = s('g', { class: hostile ? 'place invented' : 'place', transform: `translate(${x} ${y})` },
      hostile && s('path', { class: 'island', transform: `scale(${k})`, d: 'M-9 2c-1-5 4-9 9-8s10 2 9 7-4 7-9 6-8-1-9-5z' }),
      s('circle', { class: 'dot', r: (hostile ? 2.6 : 2.2) * k }),
      s('text', { x: dx * k, y: dy * k, 'text-anchor': anchor }, hostile ? country(operator.country).name : operator.name));
    this.places.set(operator, { group, x, y });
    return group;
  }

  #switch(node, small) {
    const [, , , lat, lon] = node.cells[0];
    const [x, y] = homePoint(lat, lon);
    const [dx, dy, anchor] = SWITCH_NAME_AT[node.name] ?? [8, 3, 'start'];
    return s('g', { class: 'switch', transform: `translate(${x} ${y})` },
      s('rect', { x: -3, y: -3, width: 6, height: 6 }), s('text', { x: dx, y: dy, 'text-anchor': anchor, 'font-size': small }, node.name));
  }

  #machine(name, [x, y], small, [dx, dy, anchor]) {
    return s('g', { class: 'machine', transform: `translate(${x} ${y})` },
      s('circle', { r: 4.2 }), s('text', { x: dx, y: dy, 'text-anchor': anchor, 'font-size': small }, name));
  }

  set protect(on) {
    this.#protect = on;
    this.container.classList.toggle('protecting', on);
    this.rimName.textContent = on ? 'PhreakWatch protects the border' : 'PhreakWatch only watches the border';
  }

  /** The customer in the story: { name, lat, lon }. */
  person(person) {
    this.#person = person;
    this.pin?.remove();
    const [x, y] = homePoint(person.lat, person.lon);
    this.pin = s('g', { class: 'person', transform: `translate(${x} ${y})` },
      s('circle', { class: 'aim', r: 15 }), s('path', { class: 'aim', d: 'M-21 0h11M10 0h11M0-21v11M0 10v11' }), s('path', { class: 'pin', d: 'M0 0c-4-6-6.5-8.5-6.5-12.5a6.5 6.5 0 0 1 13 0c0 4-2.5 6.5-6.5 12.5z' }), s('circle', { class: 'eye', cy: -12.5, r: 2.4 }));
    // Kept outside the clipped part, in front of the names.
    this.inside.parentNode.append(this.pin);
  }

  located(on) {
    this.pin?.classList.toggle('located', on);
  }

  /** Point on the picture for a machine of the operator. */
  #within([x, y]) {
    const { lens: [cx, cy], zoom } = this.#layout;
    return [cx + x * zoom, cy + y * zoom];
  }

  #spot(node) {
    if (!node) return this.#within(homePoint(25.1, 90.9)); // an address that nobody uses
    if (!node.home) {
      const place = this.places.get(node.operator);
      return [place.x, place.y];
    }
    if (node.cells?.length) return this.#within(homePoint(node.cells[0][3], node.cells[0][4]));
    if (node.name === 'PhreakWatch') return this.gate;
    return this.#within(node.name.endsWith('SMSC') ? CENTRE : REGISTER);
  }

  /** A light bow between two points. `lift` is how high, compared with the distance. */
  #bow([x1, y1], [x2, y2], lift) {
    const [dx, dy] = [x2 - x1, y2 - y1];
    const side = dx >= 0 ? 1 : -1;
    const [mx, my] = [(x1 + x2) / 2 + dy * lift * side, (y1 + y2) / 2 - dx * lift * side];
    return `M${x1} ${y1}Q${mx} ${my} ${x2} ${y2}`;
  }

  #legs(from, to, stopped) {
    const [a, b] = [this.#spot(from), this.#spot(to)];
    const [fromOutside, toOutside] = [!from.home, to && !to.home];
    if (fromOutside && toOutside) return [this.#bow(a, b, 0.2)];
    if (fromOutside) return stopped ? [this.#bow(a, BANGLADESH, 0.22), this.#bow(BANGLADESH, this.gate, 0)] : [this.#bow(a, BANGLADESH, 0.22), this.#bow(BANGLADESH, this.gate, 0), this.#bow(this.gate, b, 0.12)];
    if (toOutside) return [this.#bow(a, this.gate, 0.12), this.#bow(this.gate, BANGLADESH, 0), this.#bow(BANGLADESH, b, 0.22)];
    return [this.#bow(a, b, 0.22)];
  }

  /**
   * Let a message fly. look: 'attack', 'stopped', 'answer' or 'normal'. Resolves when it arrives.
   * Routes of an attack stay visible until clear().
   */
  fly(from, to, look, ms) {
    if (from && !from.home) this.#wake(from.operator, look);
    if (to && !to.home) this.#wake(to.operator, look);
    const layer = look === 'normal' ? this.below : this.above;
    const trail = this.#legs(from, to, look === 'stopped').map((d) => s('path', { class: `trail ${look}`, d }));
    layer.append(...trail);
    const lengths = trail.map((path) => path.getTotalLength());
    const total = lengths.reduce((sum, n) => sum + n, 0);
    trail.forEach((path, i) => {
      path.style.strokeDasharray = `${lengths[i]} ${lengths[i] + 1}`;
      path.style.strokeDashoffset = lengths[i];
    });
    const { text } = this.#layout;
    const head = s('circle', { class: `head ${look}`, r: text * (look === 'normal' ? 0.2 : 0.42) });
    layer.append(head);
    return new Promise((resolve) => {
      this.#flights.add({ trail, lengths, total, head, look, ms: Math.max(1, ms), start: undefined, key: `${from?.gt}`.slice(0, 6) + (to?.name || to?.operator?.id || 'nobody') + look, resolve });
      if (!this.#ticking) requestAnimationFrame((t) => this.#tick(t));
      this.#ticking = true;
      // Browsers stop drawing in hidden tabs. The story should go on.
      if (document.hidden) setTimeout(resolve, ms);
    });
  }

  #tick(now) {
    for (const flight of this.#flights) {
      flight.start ??= now;
      const progress = Math.min(1, (now - flight.start) / flight.ms);
      const done = calm.matches ? flight.total : flight.total * (1 - (1 - progress) ** 1.6);
      let before = 0;
      flight.trail.forEach((path, i) => {
        const here = Math.max(0, Math.min(flight.lengths[i], done - before));
        path.style.strokeDashoffset = flight.lengths[i] - here;
        if (done >= before && done <= before + flight.lengths[i]) {
          const { x, y } = path.getPointAtLength(here);
          flight.head.setAttribute('cx', x);
          flight.head.setAttribute('cy', y);
        }
        before += flight.lengths[i];
      });
      if (progress === 1) this.#land(flight);
    }
    this.#ticking = this.#flights.size > 0;
    if (this.#ticking) requestAnimationFrame((t) => this.#tick(t));
  }

  #land(flight) {
    this.#flights.delete(flight);
    const { trail, head, look, key } = flight;
    head.remove();
    if (look === 'stopped') this.#stop();
    if (look === 'attack' || look === 'stopped') {
      this.#kept.get(key)?.forEach((path) => path.remove());
      this.#kept.set(key, trail);
      for (const path of trail) path.classList.add('kept');
    } else {
      for (const path of trail) {
        path.classList.add('gone');
        setTimeout(() => path.remove(), 700);
      }
    }
    flight.resolve();
  }

  /** The barrier at the ring. */
  #stop() {
    const { lens: [cx, cy], text } = this.#layout;
    const [x, y] = this.gate;
    const angle = (Math.atan2(y - cy, x - cx) * 180) / Math.PI;
    const k = text / 10;
    this.bar?.remove();
    this.bar = s('g', { class: 'barrier', transform: `translate(${x} ${y}) rotate(${angle}) scale(${k})` },
      s('circle', { r: 9 }), s('path', { d: 'M-4-4l8 8M4-4l-8 8' }));
    this.above.append(this.bar);
  }

  #wake(operator, look) {
    const place = this.places.get(operator);
    if (!place) return;
    place.group.classList.toggle('attacking', look === 'attack' || look === 'stopped' || place.group.classList.contains('attacking'));
    place.group.classList.add('awake');
    clearTimeout(place.timer);
    place.timer = setTimeout(() => place.group.classList.remove('awake'), 1800);
  }

  /** Flash the ring when PhreakWatch recognises something. */
  alarm() {
    this.ring.classList.remove('alarm');
    this.ring.getBoundingClientRect(); // starts the animation again
    this.ring.classList.add('alarm');
  }

  clear() {
    for (const flight of this.#flights) flight.resolve();
    this.#flights.clear();
    this.#kept.clear();
    this.below.replaceChildren();
    this.above.replaceChildren();
    this.bar = undefined;
    this.located(false);
    for (const { group } of this.places.values()) group.classList.remove('attacking', 'awake');
  }
}
