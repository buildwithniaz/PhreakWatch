// Shared by the tests: a day in the simulated network, and hand-made messages.

import { Engine } from '../../src/detect/engine.js';
import { Profile } from '../../src/detect/profile.js';
import { OPERATIONS } from '../../src/protocol/map.js';
import { Firewall } from '../../src/sim/firewall.js';
import { MIDNIGHT, schedule } from '../../src/sim/scenario.js';
import { World } from '../../src/sim/traffic.js';
import { PROFILE } from '../../src/sim/world.js';

export const HOUR = 3600;

/** One day with attacks from the eighth hour on. Alarms are alerts of medium severity or more. */
export function playDay({ seed, protect = false, attacks, customers = 150, hours = 24 }) {
  const packets = [];
  const alerts = [];
  const engine = new Engine(new Profile(PROFILE), { enforce: protect, onAlert: (alert) => alerts.push(alert) });
  const world = new World({ seed, start: MIDNIGHT, customers, visitors: 15, tap: (packet) => packets.push(packet) });
  new Firewall(world, engine);
  world.start({ pace: 1 });
  const end = MIDNIGHT + hours * HOUR;
  const runs = attacks === null ? [] : schedule(world, { attacks, from: MIDNIGHT + 8 * HOUR, to: end - HOUR });
  world.net.run(end);
  const labels = new Map(packets.map((packet) => [packet.n, packet.label]));
  const alarms = alerts.filter((alert) => alert.severity !== 'low');
  return {
    engine, world, packets, runs, labels, alerts, alarms,
    caught: new Set(alarms.map((alert) => labels.get(alert.n)?.attack).filter(Boolean)),
    wrong: alarms.filter((alert) => !labels.get(alert.n)).map((alert) => `${alert.rule} ${alert.operation} from ${alert.from}: ${alert.because.join(' ')}`),
  };
}

/** An engine that already knows its network, so that "never seen before" counts from the start. */
export const engineFor = (profile = PROFILE, options = {}) => new Engine(new Profile(profile), { warmUp: 0, ...options });

let serial = 0;
/** A decoded message as the engine gets it. `at` is the time in seconds. */
export function ask(code, data, { from, to = '8801099000001', at = 0, type = 'begin', ssn = 7, ...rest } = {}) {
  const { name, short } = OPERATIONS[code];
  const imsi = data.imsi ?? '';
  return {
    n: ++serial, time: at, proto: 'MAP', type, from: { gt: from, ssn }, to: { gt: to, ssn: 6 }, link: { opc: 1, dpc: 2, ni: 0 }, otid: `${serial}`, dtid: '',
    context: null, target: imsi, parts: [{ kind: 'invoke', id: 1, code, name, short, global: false, data }], notes: [], cut: false, raw: Uint8Array.of(serial & 255, serial >> 8, code),
    src: from.startsWith('8801099') ? '192.0.2.10' : '203.0.113.10', dst: '', missing: 0, ...rest,
  };
}

export function answer(question, data, { at = question.time, error = '' } = {}) {
  const [{ code, name, short }] = question.parts;
  serial++;
  return {
    ...question, n: serial, time: at, type: 'end', from: question.to, to: question.from, otid: '', dtid: question.otid, target: '',
    parts: [{ kind: error ? 'error' : 'result', id: 1, code, name, short, global: false, data, error }], raw: Uint8Array.of(serial & 255, serial >> 8, code, 1),
    src: question.src === '192.0.2.10' ? '203.0.113.10' : '192.0.2.10',
  };
}

export const rules = ({ alerts }) => alerts.map((alert) => alert.rule);
