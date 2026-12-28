// A longer play: ordinary life with attacks hidden in it. Made for captures, tests and measurements,
// where the right answer has to be known beforehand.

import { ATTACKS, launch } from './attacks.js';

/** Sunday 20 December 2026, midnight in Dhaka. Always the same, so that a seed gives the same file. */
export const MIDNIGHT = Date.UTC(2026, 11, 19, 18) / 1000;

/**
 * Spread attacks over a stretch of time, in random order, each on another customer. Returns one
 * entry per attack; `label` is the mark that all its packets carry in the simulator. `loot` lists
 * what the attacker got, see won().
 */
export function schedule(world, { attacks = Object.keys(ATTACKS), from, to }) {
  const { net, random } = world;
  const step = (to - from) / attacks.length;
  const used = new Set();
  return random.shuffle(attacks).map((attack, i) => {
    const run = { attack, run: i + 1, start: undefined, victim: undefined, label: undefined, said: [], loot: [] };
    const begin = () => {
      const free = world.phones.filter((phone) => phone.on && !phone.busy && phone.at.home && !used.has(phone));
      if (!free.length) return net.after(60, begin);
      const victim = random.pick(free);
      used.add(victim);
      const kit = launch(world, attack, victim, { run: run.run, say: (text) => run.said.push(text), steal: (what, value) => run.loot.push([what, value]) });
      return Object.assign(run, { start: net.now, victim: victim.customer.imsi, label: kit.label });
    };
    net.after(from + (i + random.next() * 0.6) * step - net.now, begin);
    return run;
  });
}

/** Did the attacker reach the goal? Finding out the SIM identity on the way there does not count. */
export const won = ({ attack, loot }) => loot.some(([what]) => what === ATTACKS[attack].goal);
