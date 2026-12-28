// Measures how good PhreakWatch is, and writes the numbers into docs/ACCURACY.md, README.md and
// app/comparison.js. Takes one to two minutes: node tools/evaluate.mjs
//
// The seeds below were not used while the rules were written, so the rules are not tuned to this
// traffic. After you change a rule because of these results, pick new seeds before you measure again.

import { readFileSync, writeFileSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { Engine } from '../src/detect/engine.js';
import { Guess } from '../src/detect/guess.js';
import { Profile } from '../src/detect/profile.js';
import { Decoder } from '../src/protocol/message.js';
import { thousands } from '../src/report/view.js';
import { ATTACKS } from '../src/sim/attacks.js';
import { Firewall } from '../src/sim/firewall.js';
import { Random } from '../src/sim/random.js';
import { MIDNIGHT, schedule, won } from '../src/sim/scenario.js';
import { World } from '../src/sim/traffic.js';
import { PROFILE } from '../src/sim/world.js';
import { simpleFilters } from './filters.mjs';

const HOUR = 3600;
const MIXED = { seeds: 12, first: 61001, hours: 36, customers: 300 };
const CALM = { seeds: 12, first: 66001, hours: 5 * 24, customers: 300 };
/** These two try many things one after the other, so the first few answers always get out. */
const GRADUAL = { harvest: 'customers', scan: 'machines' };

/** Packets that come from the neighbours (203.0.113.x), as if the other cable had been forgotten. */
const incoming = ({ data }) => data[26] === 203;

function play({ seed, hours, customers, attacks, engine }) {
  const packets = [];
  // Without attacks nobody asks for the packets afterwards, and five days of them fill the memory.
  const world = new World({ seed, start: MIDNIGHT, customers, visitors: customers / 10, tap: attacks ? (packet) => packets.push(packet) : undefined });
  if (engine) new Firewall(world, engine);
  world.start({ pace: 1 });
  const end = MIDNIGHT + hours * HOUR;
  const runs = attacks ? schedule(world, { from: MIDNIGHT + 8 * HOUR, to: end - HOUR }) : [];
  world.net.run(end);
  return { packets, runs };
}

/** An engine that collects the numbers of the packets it raises an alarm about. Low alerts are notes, not alarms. */
function watcher(settings, options) {
  const alerts = [];
  const engine = new Engine(new Profile(settings), { ...options, onAlert: (alert) => alert.severity !== 'low' && alerts.push(alert.n) });
  return { engine, alerts };
}

/** Attacks that raised at least one alarm, and the alarms about packets that belong to no attack. */
function judge(packets, alerts) {
  const labels = new Map(packets.map((packet) => [packet.n, packet.label]));
  const caught = new Set(alerts.map((n) => labels.get(n)?.attack).filter(Boolean));
  return { caught: [...caught], wrong: alerts.filter((n) => !labels.get(n)).length };
}

function detect(packets, settings) {
  const { engine, alerts } = watcher(settings);
  const decoder = new Decoder();
  for (const packet of packets) for (const message of decoder.read(packet)) engine.inspect(message);
  return { ...judge(packets, alerts), messages: engine.stats.messages };
}

function mixed(seed) {
  const full = watcher(PROFILE);
  const { packets, runs: free } = play({ ...MIXED, seed, attacks: true, engine: full.engine });
  const profile = new Profile(PROFILE);
  const decoder = new Decoder();
  const guess = new Guess();
  const simple = { list: [], home: [] };
  for (const packet of packets) {
    for (const message of decoder.read(packet)) {
      guess.add(message);
      for (const name of simpleFilters(message, profile)) simple[name].push(packet.n);
    }
  }
  const random = new Random(seed);
  const result = {
    list: judge(packets, simple.list), home: judge(packets, simple.home), full: { ...judge(packets, full.alerts), messages: full.engine.stats.messages },
    guessed: detect(packets, guess.result.profile), lossy: detect(packets.filter(() => !random.chance(0.01)), PROFILE),
    oneWay: detect(packets.filter(incoming), PROFILE),
  };
  // The same evening again, but now PhreakWatch may stop messages. What does the attacker still get?
  const guard = watcher(PROFILE, { enforce: true });
  const { packets: seen, runs } = play({ ...MIXED, seed, attacks: true, engine: guard.engine });
  result.harmed = judge(seen, guard.alerts).wrong;
  result.worked = free.filter(won).map((run) => run.attack);
  result.stopped = runs.filter((run) => !won(run)).map((run) => run.attack);
  const amount = (list, id) => list.find((run) => run.attack === id).loot.find(([what]) => what === ATTACKS[id].goal)?.[1] ?? 0;
  result.gradual = Object.keys(GRADUAL).map((id) => [id, amount(free, id), amount(runs, id)]);
  return result;
}

function calm(seed) {
  const { engine, alerts } = watcher(PROFILE);
  play({ ...CALM, seed, attacks: false, engine });
  return { wrong: alerts.length, messages: engine.stats.messages };
}

if (!isMainThread) {
  parentPort.on('message', ({ kind, seed }) => parentPort.postMessage({ kind, seed, result: (kind === 'mixed' ? mixed : calm)(seed) }));
} else {
  const jobs = [...Array.from({ length: CALM.seeds }, (_, i) => ({ kind: 'calm', seed: CALM.first + i })), ...Array.from({ length: MIXED.seeds }, (_, i) => ({ kind: 'mixed', seed: MIXED.first + i }))];
  const results = { mixed: [], calm: [] };
  await Promise.all(Array.from({ length: Math.min(jobs.length, Math.max(1, availableParallelism() - 2)) }, () => new Promise((done, fail) => {
    const worker = new Worker(new URL(import.meta.url), { workerData });
    const next = () => (jobs.length ? worker.postMessage(jobs.shift()) : worker.terminate().then(done));
    worker.on('message', ({ kind, result }) => {
      results[kind].push(result);
      process.stderr.write('.');
      next();
    });
    worker.on('error', fail);
    next();
  })));
  process.stderr.write('\n');
  report(results);
}

function report({ mixed: runs, calm: quiet }) {
  const ids = Object.keys(ATTACKS);
  const count = (way) => Object.fromEntries(ids.map((id) => [id, runs.filter((run) => (run[way].caught ?? run[way]).includes(id)).length]));
  const ways = Object.fromEntries(['list', 'home', 'full', 'guessed', 'lossy', 'oneWay', 'worked', 'stopped'].map((way) => [way, count(way)]));
  const total = (way) => ids.reduce((sum, id) => sum + ways[way][id], 0);
  const wrong = (way) => runs.reduce((sum, run) => sum + run[way].wrong, 0);
  const messages = runs.reduce((sum, run) => sum + run.full.messages, 0);
  const all = runs.length * ids.length;
  const quietMessages = quiet.reduce((sum, run) => sum + run.messages, 0);
  const quietWrong = quiet.reduce((sum, run) => sum + run.wrong, 0);
  const percent = (n) => `${((100 * n) / all).toFixed(1).replace(/\.0$/, '')}%`;

  const lines = [
    `| Defence | Attacks caught | Rate | False alarms |`, `|---|---|---|---|`,
    ...[['Operation list', 'list'], ['Operation list and home network check', 'home'], ['**PhreakWatch**', 'full'], ['PhreakWatch, profile guessed from the traffic', 'guessed'], ['PhreakWatch, 1% of all packets lost', 'lossy'], ['PhreakWatch, only incoming packets recorded', 'oneWay']]
      .map(([name, way]) => `| ${name} | ${total(way)} of ${all} | ${percent(total(way))} | ${wrong(way)} |`),
  ];
  const cell = (n) => (n === runs.length ? 'all' : n === 0 ? '–' : `${n} of ${runs.length}`);
  const mean = (id, i) => runs.reduce((sum, run) => sum + run.gradual.find(([name]) => name === id)[i], 0) / runs.length;
  const stopped = (id) => (GRADUAL[id] ? `cut short: ${mean(id, 2).toFixed(1)} of ${mean(id, 1).toFixed(0)} ${GRADUAL[id]} found` : cell(ways.stopped[id]));
  const table = [
    '| Attack | Operation list | List and home check | PhreakWatch | Stopped in protect mode |', '|---|---|---|---|---|',
    ...ids.map((id) => `| \`${id}\` ${ATTACKS[id].title} | ${cell(ways.list[id])} | ${cell(ways.home[id])} | ${cell(ways.full[id])} | ${stopped(id)} |`),
  ];
  const facts = `${runs.length} runs of ${MIXED.hours} hours with all ${ids.length} attacks each: ${all} attacks hidden in ${thousands(messages)} messages.`;
  const calmFacts = `${quiet.length} other runs of ${CALM.hours / 24} days had no attacks at all: ${quietWrong} false ${quietWrong === 1 ? 'alarm' : 'alarms'} in ${thousands(quietMessages)} messages.`;
  const harmed = runs.reduce((n, run) => n + run.harmed, 0);
  const plain = ids.filter((id) => !GRADUAL[id]);
  const sum = (way) => plain.reduce((n, id) => n + ways[way][id], 0);
  const goals = `Without protection, ${total('worked') === all ? `all ${all}` : `${total('worked')} of ${all}`} attacks reached their goal. In protect mode ${sum('stopped')} of ${plain.length * runs.length} were stopped before that, and the ${Object.keys(GRADUAL).length * runs.length} bulk lookups and scans were cut short. ${harmed ? `${harmed} harmless messages were` : 'No harmless message was'} stopped.`;
  console.log([facts, calmFacts, goals, '', ...lines, '', ...table].join('\n'));

  const share = (way) => Object.fromEntries(ids.map((id) => [id, ways[way][id] / runs.length]));
  writeFileSync(new URL('../app/comparison.js', import.meta.url), `// Made by tools/evaluate.mjs. The share of attacks that each defence notices.
export const COMPARISON = ${JSON.stringify({ runs: runs.length, attacks: all, messages, quiet: { messages: quietMessages, wrong: quietWrong }, list: share('list'), home: share('home'), full: share('full') }, null, 2)};
`);
  const short = [
    `The same ${thousands(all)} attacks, hidden in ${thousands(messages)} messages of a simulated operator, against three defences:`, '',
    '| Defence | Attacks caught |', '|---|---|',
    `| A list of forbidden operations | ${percent(total('list'))} |`, `| The list, and a check of the sender's home network | ${percent(total('home'))} |`, `| **PhreakWatch** | **${percent(total('full'))}** |`, '',
    `In another ${thousands(quietMessages)} messages without any attack, PhreakWatch raised ${quietWrong || 'no'} false ${quietWrong === 1 ? 'alarm' : 'alarms'}.`,
  ];
  put('docs/ACCURACY.md', { facts: `${facts} ${calmFacts}`, goals, summary: lines.join('\n'), attacks: table.join('\n') });
  put('README.md', { short: short.join('\n') });
}

/** Replaces what stands between `<!-- name -->` and `<!-- end -->`. */
function put(file, contents) {
  const target = new URL(`../${file}`, import.meta.url);
  let text = readFileSync(target, 'utf8');
  for (const [name, content] of Object.entries(contents)) {
    text = text.replace(new RegExp(`(<!-- ${name} -->\n)[^]*?(<!-- end -->)`), (_, start, end) => `${start}${content}\n${end}`);
  }
  writeFileSync(target, text);
}
