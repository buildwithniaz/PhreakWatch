#!/usr/bin/env node
// The command line. Needs Node 20 or newer, and nothing else.

import process, { argv, env, stdout } from 'node:process';
import { parseArgs } from 'node:util';
import { UserError, say, warn } from '../src/cli/files.js';

const HELP = `PhreakWatch finds attacks in the signalling between mobile phone networks (SS7 and Diameter).

  phreakwatch demo                      try it in your browser
  phreakwatch analyze <capture>         find the attacks in a .pcap or .pcapng file (also .gz)
  phreakwatch watch --profile <file>    the same, live: tcpdump -w - sctp | phreakwatch watch ...
  phreakwatch explain <capture> <n>     show packet n, field by field (or give it hex)
  phreakwatch simulate <file>           make a capture of an invented operator with attacks in it
  phreakwatch profile [capture]         print a profile to start from
  phreakwatch rules                     list everything it can detect
  phreakwatch bench                     measure the speed on this computer

For analyze and watch
  --profile <file>    whose network this is (analyze can also find out by itself)
  --min <level>       hide incidents below low, medium, high or critical (default: medium)
  --mask              hide customer numbers in the output
  --json              one incident per line as JSON
  --html <file>       analyze: also write a report that opens in a browser
  --evidence <file>   analyze: also write the packets of each incident, with comments for Wireshark

For simulate
  --hours <n>         default 24            --attacks <list>  all (default), none, or names
  --customers <n>     default 300           --labels <file>   write the right answers as CSV
  --seed <n>          the same seed gives the same file

For demo
  --port <n>          default 8737

Exit code: 0 nothing serious, 1 at least one high or critical incident, 2 something went wrong.`;

const OPTIONS = {
  help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' }, profile: { type: 'string' }, min: { type: 'string', default: 'medium' },
  mask: { type: 'boolean' }, json: { type: 'boolean' }, html: { type: 'string' }, evidence: { type: 'string' },
  hours: { type: 'string', default: '24' }, customers: { type: 'string', default: '300' }, seed: { type: 'string' }, attacks: { type: 'string', default: 'all' },
  labels: { type: 'string' }, port: { type: 'string', default: '8737' },
};

const COMMANDS = {
  async analyze([name], options) {
    if (!name) throw new UserError('Which file? For example: phreakwatch analyze day.pcapng');
    return (await import('../src/cli/analyze.js')).analyze(name, options);
  },
  watch: async (_, options) => (await import('../src/cli/analyze.js')).watch(options),
  explain: async (words) => (await import('../src/cli/explain.js')).explain(words),
  simulate: async ([name], options) => (await import('../src/cli/simulate.js')).simulateCommand(name, options),
  bench: async () => (await import('../src/cli/simulate.js')).bench(),
  async profile([name]) {
    const { PROFILE } = await import('../src/sim/world.js');
    const guess = name && await (await import('../src/cli/analyze.js')).guessProfile(name);
    if (name && !guess) throw new UserError(`${name} has no messages that show whose network it is.`);
    say(JSON.stringify(guess ? guess.profile : PROFILE, null, 2));
    if (guess) warn(`\nThis was guessed from the traffic${guess.sure ? '' : ' and is uncertain'}. Check it, and add your roaming partners.`);
    return 0;
  },
  async rules() {
    const { RULES } = await import('../src/detect/rules.js');
    for (const { id, severity, title, technique } of Object.values(RULES)) say(`${id}  ${severity.padEnd(8)}  ${technique.padEnd(11)}  ${title}`);
    return 0;
  },
  async demo(_, options) {
    const { serve } = await import('../src/cli/server.js');
    const { url } = await serve(Number(options.port));
    say(`Open ${url} in your browser. Ctrl+C stops it.`);
    return undefined;
  },
};

async function main() {
  let parsed;
  try {
    parsed = parseArgs({ args: argv.slice(2), options: OPTIONS, allowPositionals: true });
  } catch (error) {
    throw new UserError(`${error.message.split('. ')[0]}. Try: phreakwatch --help`);
  }
  const { values, positionals: [command, ...words] } = parsed;
  if (values.version) {
    const { default: info } = await import('../package.json', { with: { type: 'json' } });
    say(info.version);
    return 0;
  }
  if (values.help || !command || command === 'help') {
    say(HELP);
    return 0;
  }
  if (!Object.hasOwn(COMMANDS, command)) throw new UserError(`I do not know "${command}". Try: phreakwatch --help`);
  const { SEVERITIES } = await import('../src/detect/rules.js');
  if (!SEVERITIES.includes(values.min)) throw new UserError(`--min must be one of: ${SEVERITIES.join(', ')}.`);
  values.colour = env.NO_COLOR === undefined && Boolean(stdout.isTTY);
  return COMMANDS[command](words, values);
}

// `phreakwatch analyze … | head` closes the pipe early. That is not an error.
stdout.on('error', (error) => process.exit(error.code === 'EPIPE' ? 0 : 2));

main().then((code) => { process.exitCode = code; }, (error) => {
  warn(error instanceof UserError ? error.message : `This should not happen, please report it: ${error.stack}`);
  process.exitCode = 2;
});
