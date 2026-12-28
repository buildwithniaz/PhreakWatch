// Puts the page together: takes what happens in the lab and shows it step by step.

import { describe } from '../src/detect/words.js';
import { Checker } from './check.js';
import { comparison } from './compare.js';
import { thousands as big } from '../src/report/view.js';
import { $, Hurry, calm, h, timeOf } from './dom.js';
import { Inspector } from './inspector.js';
import { ATTACKS, Lab } from './lab.js';
import { NetworkMap } from './map.js';
import { PhoneView } from './phone.js';
import { quiet, storyOf } from './story.js';

const SPEED = 60; // ordinary life runs this much faster than real time
const FEATURED = ['steal-code', 'find-phone', 'empty-wallet', 'redirect-calls', 'hidden-field', 'harvest'];
const GROUPS = { spy: 'Spy on somebody', steal: 'Steal', break: 'Cut somebody off', hide: 'Hide from filters', scan: 'Search the network' };

const lab = new Lab();
const { customer } = lab.victim;
const map = new NetworkMap($('map'), lab.world.home.switches);
const phone = new PhoneView(customer, lab.place);
const inspector = new Inspector($('packets'));
new Checker($('checker'));
comparison($('comparison'));

let ready = false;
let running = '';
let waiting = ''; // an attack chosen before the network is ready, or while another one is still playing
let hurry = new Hurry();
let loot = false;
let won = false; // did the attacker reach the goal?

// ---- the attacker's side ---------------------------------------------------------------

function attackButton(id, withText) {
  const { title, text } = ATTACKS[id];
  return h('li', null, h('button', { type: 'button', class: 'attack', 'data-attack': id, onclick: () => choose(id) }, h('b', null, title), withText && h('span', null, text)));
}

$('attacks').replaceChildren(...FEATURED.map((id) => attackButton(id, true)));
$('all').replaceChildren(
  h('summary', null, `All ${Object.keys(ATTACKS).length} attacks`),
  h('div', { class: 'groups' }, Object.entries(GROUPS).map(([group, name]) => h('div', null,
    h('h3', null, name), h('ul', null, Object.keys(ATTACKS).filter((id) => ATTACKS[id].group === group).map((id) => attackButton(id)))))),
);

function screen(text, kind) {
  $('screen').append(h('li', { class: kind }, text));
  $('screen').scrollTop = $('screen').scrollHeight;
}

function clearScreen(first) {
  $('screen').replaceChildren();
  screen(first, 'first');
}

// ---- small views -----------------------------------------------------------------------

const caption = (text, look = '') => {
  $('caption').textContent = text;
  $('caption').className = look;
};

function counts() {
  const { stats } = lab.engine;
  $('clock').textContent = timeOf(lab.now);
  $('checked').textContent = big(stats.messages);
  $('alerts').textContent = big(stats.alerts);
  $('stopped').textContent = big(stats.blocked);
  phone.clock(timeOf(lab.now, false));
}

const setMode = (protect) => {
  document.querySelector(`input[name=mode][value=${protect ? 'protect' : 'watch'}]`).checked = true;
  lab.protect = protect;
  map.protect = protect;
};
for (const input of document.querySelectorAll('input[name=mode]')) input.addEventListener('change', () => setMode(input.value === 'protect'));

const calmWords = () => quiet('All quiet', `It has checked ${big(lab.engine.stats.messages)} messages since midnight. Customers travel, texts arrive from abroad, a login service sends codes. Some of it looks a little like an attack, and none of it raised an alert.`);

/** The big button always offers the next sensible step. */
function offer(label, action, look = 'go') {
  $('go').textContent = label;
  $('go').className = look;
  $('go').disabled = !action;
  $('go').onclick = action ?? null;
}

// ---- words for messages ----------------------------------------------------------------

const upper = (text) => text[0].toUpperCase() + text.slice(1);
const lower = (text) => text[0].toLowerCase() + text.slice(1);

function nameOf(node) {
  if (!node) return 'an address that does not exist';
  if (!node.home) return node.operator.name;
  if (node.name === 'PhreakWatch') return 'PhreakWatch';
  if (node.cells?.length) return `the switch in ${node.name}`;
  return node.name.endsWith('SMSC') ? 'the text centre' : 'the customer register';
}

function sentence({ message, from, to }) {
  const who = upper(nameOf(from));
  const part = message.parts.find((p) => p.kind === 'invoke');
  if (part?.sms && from.home && to && !to.home) return `${who} sent the text to ${nameOf(to)}, where it thinks the phone is.`;
  if (part) return `${who} ${lower(describe({ part }))}.`;
  const [answer] = message.parts;
  return answer?.kind === 'error' ? `${who} refused.` : `${who} answered.`;
}

// ---- playing an attack -----------------------------------------------------------------

function choose(id) {
  if (ready && !running) {
    run(id);
    return;
  }
  waiting = id;
  mark(id);
  hurry.now();
}

function mark(id) {
  for (const button of document.querySelectorAll('[data-attack]')) button.classList.toggle('current', button.dataset.attack === id);
}

/** Bring the map to the top of the window, so that the three stories below it are in view as well. */
const showStage = () => $('field').scrollIntoView({ behavior: calm.matches ? 'auto' : 'smooth' });

async function run(id) {
  running = id;
  showStage();
  hurry = new Hurry();
  const { title, notice } = ATTACKS[id];
  const seen = new Map();
  let last = '';
  won = false;
  offer('Skip to the end', () => hurry.now(), 'go running');
  mark(id);
  map.clear();
  inspector.reset();
  clearScreen(title);
  lab.start(id);
  phone.reset(lab.place);
  $('story').replaceChildren(quiet('Nothing yet', 'Every message that crosses the border passes here first.'));
  counts();
  history.replaceState(null, '', `#attack=${id}${lab.protect ? '&mode=protect' : ''}`);
  await hurry.wait(500);

  for (let events = lab.next(); events; events = lab.next()) {
    for (const event of events) await show[event.kind](event, seen, (kind) => { last = kind; }); // eslint-disable-line no-await-in-loop
    counts();
  }

  const { incident } = lab;
  const stopped = Boolean(incident?.stopped);
  phone.say(stopped ? (last === 'text' ? 'The code arrived where it belongs.' : 'Nothing happened to this phone.') : notice);
  caption(!lab.protect ? 'PhreakWatch saw everything, but was only watching.' : !won ? 'Stopped at the border.' : stopped ? 'Stopped, but the first answers were already out.' : 'It was noticed, but not stopped.', lab.protect && !won ? 'good' : '');
  inspector.settle();
  running = '';
  if (waiting) {
    const next = waiting;
    waiting = '';
    run(next);
  } else if (!lab.protect) {
    offer('Protect the network and try again', () => {
      setMode(true);
      run(id);
    });
  } else {
    const next = FEATURED[(FEATURED.indexOf(id) + 1) % FEATURED.length];
    offer(`Next: ${lower(ATTACKS[next].title)}`, () => {
      setMode(false);
      run(next);
    });
  }
}

const show = {
  async message(event, seen) {
    const { message, result, from, to, attack } = event;
    const invoke = message.parts.some((part) => part.kind === 'invoke');
    const stopped = lab.protect && result.verdict === 'block';
    const suspicious = result.verdict === 'block';
    const look = stopped ? 'stopped' : !invoke ? 'answer' : attack && (!from.home || (to && !to.home)) ? 'attack' : 'inside';
    const text = sentence(event);
    // The same step again and again is shown faster and faster.
    const times = (seen.get(text) ?? 0) + 1;
    seen.set(text, times);
    const full = invoke ? 1250 : 700;
    const ms = times < 3 ? full : Math.max(45, full / (times * 1.6));
    inspector.add({ packet: event.packet, title: message.parts[0]?.name || message.type, from: upper(nameOf(from)), to: nameOf(to), look, suspicious, reasons: result.alerts.map((a) => `${a.rule} ${a.title}: ${a.because[0]}`) });
    caption(stopped ? `Stopped: ${text}` : times > 2 ? `${text} (${times} times)` : text, stopped ? 'good' : suspicious ? 'bad' : '');
    counts();
    const flight = map.fly(from, to, look, hurry.on ? 1 : ms * 0.8);
    if (times < 3) await Promise.race([flight, hurry.wait(ms)]);
    await hurry.wait(times < 3 ? ms * 0.2 : ms);
    if (suspicious) map.alarm();
    const { place, right } = lab.believed;
    phone.believe(place, right);
  },

  async say({ text }) {
    screen(text, loot ? 'loot' : undefined);
    loot = false;
    await hurry.wait(420);
  },

  async steal({ what }) {
    won ||= what === ATTACKS[running].goal;
    loot = true; // the next line on the screen tells what it is
    if (what === 'location') map.located(true);
  },

  async text({ sms }, seen, note) {
    if (!sms.silent && !sms.forSim) note('text');
    phone.text(sms, running === 'fake-text');
    await hurry.wait(900);
  },

  async money({ left }) {
    phone.wallet(left, true);
    await hurry.wait(600);
  },

  async incident({ incident }) {
    $('story').replaceChildren(storyOf(incident, { who: incident.victim ? customer.name : undefined }));
  },
};

// ---- ordinary life ---------------------------------------------------------------------

let visible = true;
new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; }).observe($('field'));

let before;
function idle(now) {
  requestAnimationFrame(idle);
  const seconds = Math.min(0.1, (now - (before ?? now)) / 1000);
  before = now;
  if (running || !visible) return;
  const events = lab.live(seconds * SPEED);
  if (!calm.matches) for (const { kind, from, to } of events.slice(0, 2)) if (kind === 'message') map.fly(from, to, 'normal', 1500);
  counts();
}

/** Half a day of ordinary life goes by first, in small pieces so that the page stays quick. */
async function warmUp() {
  while (lab.now < lab.ready) {
    const until = performance.now() + 14;
    while (lab.now < lab.ready && performance.now() < until) lab.live(60);
    counts();
    await new Promise((resume) => { setTimeout(resume); }); // eslint-disable-line no-await-in-loop
  }
  ready = true;
  const [, , , lat, lon] = lab.victim.cell;
  map.person({ name: customer.name, lat, lon });
  phone.reset(lab.place);
  clearScreen('Pick an attack to begin.');
  $('story').replaceChildren(calmWords());
  offer(ATTACKS['steal-code'].title, () => run('steal-code'));
  requestAnimationFrame(idle);

  const first = waiting || wish.get('attack');
  waiting = '';
  if (Object.hasOwn(ATTACKS, first)) run(first);
}

const wish = new URLSearchParams(location.hash.slice(1));
setMode(wish.get('mode') === 'protect');
clearScreen('Waiting for the network …');
warmUp();
