// Whole days in the simulated network: every attack is caught, and ordinary life is left alone.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Engine } from '../src/detect/engine.js';
import { Guess } from '../src/detect/guess.js';
import { Profile } from '../src/detect/profile.js';
import { RULES } from '../src/detect/rules.js';
import { Decoder } from '../src/protocol/message.js';
import { ATTACKS } from '../src/sim/attacks.js';
import { Random } from '../src/sim/random.js';
import { won } from '../src/sim/scenario.js';
import { PROFILE } from '../src/sim/world.js';
import { playDay } from './helpers/play.js';

const ALL = Object.keys(ATTACKS);

function detect(packets, settings) {
  const alarms = [];
  const engine = new Engine(new Profile(settings), { onAlert: (alert) => alert.severity !== 'low' && alarms.push(alert) });
  const decoder = new Decoder();
  for (const packet of packets) for (const message of decoder.read(packet)) engine.inspect(message);
  return { alarms, engine };
}

const day = playDay({ seed: 11 });

test('without protection every attack reaches its goal', () => {
  assert.deepEqual(day.runs.filter((run) => !won(run)).map((run) => run.attack), []);
});

test('watching: all attacks are caught and nothing else raises an alarm', () => {
  assert.deepEqual(ALL.filter((id) => !day.caught.has(id)), [], 'missed');
  assert.deepEqual(day.wrong, [], 'false alarms');
});

test('every alert names a rule that exists, gives a reason and belongs to an incident', () => {
  const known = new Set(day.engine.incidents.all.map((incident) => incident.id));
  for (const alert of day.alerts) {
    assert.ok(RULES[alert.rule], alert.rule);
    assert.ok(alert.because.length > 0 && alert.because.every((reason) => /^\S.*[.]$/.test(reason)), alert.because.join('|'));
    assert.ok(known.has(alert.incident));
  }
});

test('an attack is one story, not a pile of alerts', () => {
  const { all } = day.engine.incidents;
  assert.ok(all.length <= ALL.length + 2, `${all.length} incidents for ${ALL.length} attacks`);
  for (const { steps } of all) assert.deepEqual(steps.map((s) => s.time), steps.map((s) => s.time).sort((a, b) => a - b), 'steps are in order');
});

test('without a profile the network is recognised from the traffic', () => {
  const guess = new Guess();
  const decoder = new Decoder();
  for (const packet of day.packets) for (const message of decoder.read(packet)) guess.add(message);
  const { profile, sure } = guess.result;
  assert.ok(sure);
  assert.deepEqual([profile.country, profile.imsi, profile.addresses, profile.realms], ['BD', ['47099'], ['88010'], PROFILE.realms]);
  assert.deepEqual(profile.outside.ip.length, 2, 'both neighbours are found');
  const { alarms } = detect(day.packets, profile);
  assert.deepEqual(ALL.filter((id) => !alarms.some((alarm) => day.labels.get(alarm.n)?.attack === id)), []);
  assert.equal(alarms.filter((alarm) => !day.labels.get(alarm.n)).length, 0);
});

test('lost packets do not turn into false alarms', () => {
  const random = new Random(3);
  const kept = day.packets.filter(() => !random.chance(0.01));
  const { alarms, engine } = detect(kept, PROFILE);
  assert.deepEqual(alarms.filter((alarm) => !day.labels.get(alarm.n)).map((alarm) => alarm.rule), []);
  const lost = day.packets.length - kept.length;
  assert.ok(Math.abs(engine.stats.missing - lost) <= 3, `${lost} packets are missing, ${engine.stats.missing} were noticed`);
});

test('a recording of one direction only does not turn into false alarms', () => {
  const quiet = playDay({ seed: 14, attacks: null, customers: 200 });
  const incoming = ({ data }) => data[26] === 203; // from 203.0.113.x, the address of the neighbours
  for (const keep of [incoming, (packet) => !incoming(packet)]) assert.deepEqual(detect(quiet.packets.filter(keep), PROFILE).alarms, []);
  // Even without the answers, most attacks can be recognised.
  const { alarms } = detect(day.packets.filter(incoming), PROFILE);
  assert.deepEqual(alarms.filter((alarm) => !day.labels.get(alarm.n)).map((alarm) => alarm.rule), []);
  assert.ok(new Set(alarms.map((alarm) => day.labels.get(alarm.n)?.attack)).size >= 15);
});

test('protecting: the attackers do not reach their goals, and nobody else is stopped', () => {
  const { runs, wrong, engine } = playDay({ seed: 12, protect: true });
  assert.deepEqual(wrong, []);
  // Somebody who tries number after number, or address after address, gets the first few answers.
  const early = { harvest: 20, scan: 8 };
  for (const run of runs.filter(won)) {
    const without = early[run.attack];
    assert.ok(without, `${run.attack} got ${JSON.stringify(run.loot)}`);
    assert.ok(run.loot[0][1] <= without / 2, `${run.attack} got ${run.loot[0][1]} of ${without}`);
  }
  assert.ok(engine.stats.blocked > 20);
});

test('paging finds a takeover that no rule can prove', () => {
  // From a country nearby, hours after the phone was last seen: the trip is possible.
  const { runs, alarms, wrong } = playDay({ seed: 13, protect: true, attacks: Array(8).fill('steal-code-slowly') });
  assert.deepEqual(wrong, []);
  assert.ok(alarms.some((alarm) => /We paged the phone/.test(alarm.because[0])));
  assert.ok(runs.filter(won).length <= 1, 'only a phone that is switched off cannot be paged');
});
