// `phreakwatch analyze`: find the attacks in a capture. `phreakwatch watch`: the same, live.

import { readFileSync } from 'node:fs';
import process, { stdout } from 'node:process';
import { writeCapture } from '../capture/capture.js';
import { Engine } from '../detect/engine.js';
import { Guess } from '../detect/guess.js';
import { Profile, ProfileError } from '../detect/profile.js';
import { SEVERITIES } from '../detect/rules.js';
import { Decoder } from '../protocol/message.js';
import { htmlReport } from '../report/html.js';
import { incidentText, painter, stepText } from '../report/text.js';
import { SERIOUS, bySeverity, headline, remarks, viewOf } from '../report/view.js';
import { UserError, packetGroups, progress, reason, save, say, warn } from './files.js';

const GUESS_FROM = 200000; // packets that are enough to recognise a network

export function readProfile(name) {
  try {
    return JSON.parse(readFileSync(name, 'utf8'));
  } catch (error) {
    throw new UserError(error instanceof SyntaxError ? `The profile ${name} is not valid JSON: ${error.message}` : `I cannot read the profile ${name}: ${reason(error)}`);
  }
}

function check(settings) {
  try {
    return new Profile(settings);
  } catch (error) {
    if (error instanceof ProfileError) throw new UserError(`The profile has a mistake. ${error.message}`);
    throw error;
  }
}

/** Reads the start of a capture to find out whose network it shows. */
export async function guessProfile(name) {
  const guess = new Guess();
  const decoder = new Decoder();
  const show = progress('Finding out whose network this is');
  let packets = 0;
  for await (const group of packetGroups(name)) {
    for (const packet of group) for (const message of decoder.read(packet)) guess.add(message);
    show(packets += group.length);
    if (packets > GUESS_FROM) break;
  }
  show();
  return guess.result;
}

export async function analyze(name, options) {
  if (options.mask && options.evidence) throw new UserError('--mask and --evidence do not go together: a capture holds the real numbers.');
  const own = options.profile ? readProfile(options.profile) : undefined;
  const guess = own ? undefined : await guessProfile(name);
  if (!own && !guess) {
    say('There are no SS7 or Diameter messages with full addresses in this capture, so there is nothing to check.');
    return 0;
  }
  const profile = check(own ?? guess.profile);
  const engine = new Engine(profile);
  const decoder = new Decoder();
  const show = progress('Checking');
  const span = { first: undefined, last: undefined };
  let packets = 0;
  for await (const group of packetGroups(name)) {
    for (const packet of group) {
      span.first ??= packet.time;
      span.last = Math.max(span.last ?? 0, packet.time);
      for (const message of decoder.read(packet)) engine.inspect(message);
    }
    show(packets += group.length);
  }
  show();

  const found = engine.incidents.all.filter((i) => SEVERITIES.indexOf(i.severity) >= SEVERITIES.indexOf(options.min)).sort(bySeverity);
  const hidden = engine.incidents.all.length - found.length;
  const views = found.map((incident) => viewOf(incident, options));
  const summary = headline(found, { ...span, messages: engine.stats.messages });
  const network = guess
    ? `Home network guessed from the traffic: ${guess.profile.name.replace(/^The/, 'the')}, addresses ${[...guess.profile.addresses, ...guess.profile.realms].join(', ') || 'unknown'}.${guess.sure ? '' : ' This guess is uncertain.'}`
    : `Home network: ${own.name}.`;
  const note = remarks(engine.stats);

  if (options.json) for (const view of views) say(jsonLine(view));
  else {
    const look = { colour: options.colour, width: Math.min(stdout.columns || 100, 120) };
    for (const view of views) say(`${incidentText(view, look)}\n`);
    say(painter(options.colour)('bold', summary));
    if (hidden) say(`${hidden} less serious ${hidden === 1 ? 'one is' : 'ones are'} not shown. Use --min low to see all.`);
    say(network);
    if (note) say(note);
    if (guess) say('For real use, write a profile. "phreakwatch profile <file>" gives you a start.');
  }
  if (options.html) {
    save(options.html, htmlReport(views, { source: name.split(/[\\/]/).at(-1), summary, network: [network, note].filter(Boolean).join(' ') }));
    warn(`Report written to ${options.html}`);
  }
  if (options.evidence) warn(`${await saveEvidence(name, options.evidence, views)} packets written to ${options.evidence}`);
  return found.some((incident) => SERIOUS.has(incident.severity)) ? 1 : 0;
}

/** Copies the packets of all steps into a new capture, each with a comment that Wireshark shows. */
async function saveEvidence(name, target, views) {
  const comments = new Map();
  for (const view of views) {
    for (const step of view.steps) {
      if (!step.packet) continue;
      const note = `Incident ${view.id}: ${view.title}\n${step.mark ? `${step.mark}: ` : ''}${step.text}${step.rules.length ? ` (${step.rules.join(', ')})` : ''}`;
      comments.set(step.packet, [...(comments.get(step.packet) ?? []), note]);
    }
  }
  const packets = [];
  for await (const group of packetGroups(name)) {
    for (const packet of group) if (comments.has(packet.n)) packets.push({ ...packet, comment: comments.get(packet.n).join('\n') });
    if (packets.length === comments.size) break;
  }
  save(target, writeCapture(packets));
  return packets.length;
}

/** One incident as one line, for a SIEM. Times are ISO 8601 in UTC. */
function jsonLine(view) {
  const time = (seconds) => new Date(seconds * 1000).toISOString();
  return JSON.stringify({
    ...view, first: time(view.first), last: time(view.last), steps: view.steps.map((step) => ({ ...step, time: time(step.time) })),
  });
}

/** Reads a live capture until it ends or somebody presses Ctrl+C. */
export async function watch(options) {
  if (!options.profile) throw new UserError('For live traffic I need to know your network: phreakwatch watch --profile my-network.json\n"phreakwatch profile" prints an example to start from.');
  const look = { colour: options.colour, width: Math.min(stdout.columns || 100, 120) };
  const paint = painter(options.colour);
  const least = SEVERITIES.indexOf(options.min);
  const told = new WeakMap(); // incident -> the steps that are already on the screen
  const tell = (incident) => {
    if (SEVERITIES.indexOf(incident.severity) < least) return;
    const view = viewOf(incident, options);
    if (options.json) return say(jsonLine(view));
    const before = told.get(incident);
    told.set(incident, new Set(incident.steps));
    if (!before) return say(`${incidentText(view, look)}\n`);
    const news = view.steps.filter((_, i) => !before.has(incident.steps[i]));
    if (!news.length) return undefined;
    say(`${paint(view.severity, view.severity.toUpperCase())}  ${paint('bold', view.title)}  ${paint('soft', `news about #${view.id}`)}`);
    return say(`${news.map((step) => stepText(step, look)).join('\n')}\n`);
  };
  const engine = new Engine(check(readProfile(options.profile)), { onIncident: tell });
  const span = { first: undefined, last: undefined };
  const finish = () => {
    if (!options.json) say(headline(engine.incidents.all, { ...span, messages: engine.stats.messages }));
    return engine.incidents.all.some((incident) => SERIOUS.has(incident.severity)) ? 1 : 0;
  };
  process.once('SIGINT', () => process.exit(finish()));
  const decoder = new Decoder();
  for await (const group of packetGroups('-')) {
    for (const packet of group) {
      span.first ??= packet.time;
      span.last = packet.time;
      for (const message of decoder.read(packet)) engine.inspect(message);
    }
  }
  return finish();
}
