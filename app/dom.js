// Small helpers to build the page. Everything that comes from a packet goes in as text, never as
// HTML, so a hostile capture file cannot run anything here.

const SVG = 'http://www.w3.org/2000/svg';

function fill(node, props, children) {
  for (const [name, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...children.flat(3).filter((child) => child !== undefined && child !== null && child !== false).map((child) => (child instanceof Node ? child : String(child))));
  return node;
}

/** h('button', { class: 'big', onclick: go }, 'Start') */
export const h = (tag, props, ...children) => fill(document.createElement(tag), props, children);
/** The same for drawings. */
export const s = (tag, props, ...children) => fill(document.createElementNS(SVG, tag), props, children);

export const $ = (id) => document.getElementById(id);

const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit', timeZone: 'Asia/Dhaka' });
const stamp = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC' });
/** Time of day in Dhaka, "14:05:09" or "14:05". */
export const timeOf = (seconds, precise = true) => clock.format(seconds * 1000).slice(0, precise ? 8 : 5);
/** For captures from anywhere: date and time in UTC. */
export const dateOf = (seconds) => `${stamp.format(seconds * 1000)} UTC`;

export const calm = matchMedia('(prefers-reduced-motion: reduce)');

/** A pause that ends early when somebody calls `hurry.now()`. */
export class Hurry {
  #waiting = new Set();
  on = false;

  wait(ms) {
    if (this.on || ms <= 0) return Promise.resolve();
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        this.#waiting.delete(done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.#waiting.add(done);
    });
  }

  now() {
    this.on = true;
    for (const done of [...this.#waiting]) done();
  }
}
