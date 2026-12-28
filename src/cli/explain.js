// `phreakwatch explain`: what does this message say? Takes hex, or a packet from a capture.

import { existsSync } from 'node:fs';
import { oddity } from '../detect/words.js';
import { fromHex } from '../lib/bytes.js';
import { treeText } from '../lib/tree.js';
import { inspect } from '../protocol/message.js';
import { UserError, packetGroups, say } from './files.js';

/** Ways to read plain hex, best guess first: Ethernet, IP, SCTP, SCCP, MTP3. */
const LINKS = [1, 101, 248, 142, 141];

export async function explain([what, number]) {
  if (!what) throw new UserError('Give me hex, or a capture and a packet number:\n  phreakwatch explain 6249 4804 …\n  phreakwatch explain day.pcapng 1234');
  if (existsSync(what)) return show(await packetFrom(what, number));
  let data;
  try {
    data = fromHex([what, number].join(''));
  } catch {
    throw new UserError(`"${what.slice(0, 40)}" is neither a file nor hex.`);
  }
  const results = LINKS.map((link) => inspect({ n: 1, time: 0, link, data })).filter(({ messages }) => messages.length);
  return show(results.find(({ messages }) => messages.some((m) => m.parts.length && !m.broken)) ?? results[0]);
}

async function packetFrom(name, number) {
  const wanted = Number(number);
  if (!Number.isInteger(wanted) || wanted < 1) throw new UserError(`Which packet? For example: phreakwatch explain ${name} 1`);
  for await (const group of packetGroups(name)) {
    const packet = group.find(({ n }) => n === wanted);
    if (packet) return inspect(packet);
  }
  throw new UserError(`${name} has no packet ${wanted}.`);
}

function show(result) {
  if (!result?.tree.length) {
    say('There is no SS7 or Diameter message in it.');
    return 1;
  }
  say(treeText(result.tree));
  for (const { broken, notes } of result.messages) {
    if (broken) say(`\nThis message is broken: ${broken}`);
    for (const note of notes) say(`\nUnusual: ${oddity(note)}`);
  }
  return 0;
}
