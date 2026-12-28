// `phreakwatch simulate`: a capture of an invented operator with attacks hidden in it, and a list of
// the right answers. `phreakwatch bench`: how fast is the detector on this computer?

import { writeCapture } from '../capture/capture.js';
import { Engine } from '../detect/engine.js';
import { Profile } from '../detect/profile.js';
import { Decoder } from '../protocol/message.js';
import { plural, thousands } from '../report/view.js';
import { ATTACKS } from '../sim/attacks.js';
import { MIDNIGHT, schedule } from '../sim/scenario.js';
import { World } from '../sim/traffic.js';
import { PROFILE } from '../sim/world.js';
import { UserError, save, say } from './files.js';

const HOUR = 3600;

function number(name, value, low, high) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < low || n > high) throw new UserError(`--${name} must be a number from ${low} to ${high}.`);
  return n;
}

function attackList(value) {
  if (value === 'all') return Object.keys(ATTACKS);
  if (value === 'none') return [];
  const ids = value.split(',').map((id) => id.trim()).filter(Boolean);
  const wrong = ids.find((id) => !ATTACKS[id]);
  if (wrong) throw new UserError(`There is no attack "${wrong}". Choose from: ${Object.keys(ATTACKS).join(', ')}`);
  return ids;
}

/** Returns { packets, runs }. The attacks start after a third of the time, when the detector knows the network. */
export function simulate({ hours, customers, seed, attacks }) {
  const packets = [];
  const world = new World({ seed, start: MIDNIGHT, customers, visitors: Math.round(customers / 10), tap: (packet) => packets.push(packet) });
  world.start({ pace: 1 });
  const end = MIDNIGHT + hours * HOUR;
  const runs = schedule(world, { attacks, from: MIDNIGHT + (hours * HOUR) / 3, to: end - Math.min(HOUR, (hours * HOUR) / 10) });
  world.net.run(end);
  return { packets, runs };
}

export function simulateCommand(name, options) {
  if (!name) throw new UserError('Where shall I write the capture? For example: phreakwatch simulate day.pcapng');
  const { packets, runs } = simulate({
    hours: number('hours', options.hours, 1, 24 * 14), customers: number('customers', options.customers, 20, 20000),
    seed: number('seed', options.seed ?? Math.floor(Math.random() * 1e6), 0, 2 ** 32 - 1), attacks: attackList(options.attacks),
  });
  save(name, writeCapture(packets.map(({ time, data }) => ({ time, data }))));
  say(`${plural(packets.length, 'packet')} with ${plural(runs.length, 'attack')} written to ${name}`);
  if (options.labels) {
    const lines = packets.filter((packet) => packet.label).map(({ n, label }) => `${n},${label.attack},${label.run}`);
    save(options.labels, `packet,attack,run\n${lines.join('\n')}\n`);
    say(`The right answers (${plural(lines.length, 'packet')} that belong to attacks) are in ${options.labels}`);
  }
  say(`Now try: phreakwatch analyze ${name}`);
  return 0;
}

export function bench() {
  say('Making traffic …');
  const { packets } = simulate({ hours: 24, customers: 600, seed: 1, attacks: Object.keys(ATTACKS) });
  let count = 0;
  let engine;
  const start = performance.now();
  while (performance.now() - start < 5000) {
    engine = new Engine(new Profile(PROFILE));
    const decoder = new Decoder();
    for (const packet of packets) for (const message of decoder.read(packet)) engine.inspect(message);
    count += packets.length;
  }
  const seconds = (performance.now() - start) / 1000;
  say(`${thousands(count / seconds)} packets per second on one core, decoding and detection together (${thousands(packets.length)} different packets, ${process.version}).`);
  return 0;
}
