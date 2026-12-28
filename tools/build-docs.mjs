// Writes docs/DETECTIONS.md from the rule book: node tools/build-docs.mjs
// test/docs.test.js fails when somebody changes a rule and forgets to run this.

import { writeFileSync } from 'node:fs';
import { GROUPS, RULES } from '../src/detect/rules.js';

const ABOUT = {
  1: 'Some questions exist only for machines inside one network. From another network they are always wrong, whoever asks.',
  2: 'These are fine when the home network of a customer asks them. So the sender is compared with the network code in the SIM identity.',
  3: 'These are fine when the customer is really there. So PhreakWatch has to remember where every phone was last seen.',
  4: 'What a text looks like, and whether the sender did what every real text centre does before.',
  5: 'Messages that are legal, but written in a way that normal equipment never uses.',
  6: 'Harmless one by one, but not together.',
};

export function detections() {
  const rules = Object.values(RULES);
  return `# What PhreakWatch detects

<!-- Made by tools/build-docs.mjs from src/detect/rules.js. Change the rules there. -->

${rules.length} rules in ${Object.keys(GROUPS).length} groups. The first three groups follow the filter categories of the GSMA, the
organisation of the mobile phone companies (documents FS.11 for SS7 and FS.19 for Diameter). The
technique is the matching entry in [MoTIF](https://misp-galaxy.org/gsma-motif/), the GSMA's list of
attack techniques. The severity is the usual one: a rule can go up or down with the evidence.

| Rule | Detection | Severity | Technique |
|---|---|---|---|
${rules.map((r) => `| [${r.id}](#${r.id.toLowerCase()}) | ${r.title} | ${r.severity} | ${r.technique} |`).join('\n')}

- [How a registration abroad is judged](#how-a-registration-abroad-is-judged)
- [Recordings with holes](#recordings-with-holes)
- [Exceptions](#exceptions)
- [Adding a rule](#adding-a-rule)
${Object.entries(GROUPS).map(([number, name]) => `
## ${name}

${ABOUT[number]}
${rules.filter((r) => r.id[3] === number).map((r) => `
### ${r.id}

**${r.title}** (${r.severity}, ${r.technique})

${r.what} ${r.why}

What to do: ${r.advice}
`).join('')}`).join('')}
## How a registration abroad is judged

A registration abroad is the most important message of all, because it is normal when somebody
travels and very bad when nobody does. PhreakWatch adds up points:

| What is odd | Points |
|---|---|
| Nobody can travel that fast (faster than 1,000 km/h, measured between the borders of the two countries) | 100 |
| There is no roaming agreement with that network | 100 |
| It names a switch that belongs to somebody else | 60 |
| The same network asked for the route to this customer before, and never sent a text | 40 |
| It never asked for the keys that a real switch needs | 30 |
| None of our customers has ever registered at that network | 20 |
| The switch has never been seen before | 15 |

40 points raise an alarm, 60 points block the message. With fewer points a firewall can ask the
phone itself: \`inspect()\` then returns \`check\`, and the simulator pages the phone at its last switch
before it lets the message pass. If the phone answers there, the registration is false (PW-303).
The same happens with a request for keys (PW-304), and when the first message about a customer is an
action from abroad (PW-305).

Without paging, a false registration still shows itself later: when the phone is back at home faster
than anybody can travel, it was never away (PW-301).

## Recordings with holes

Many rules draw a conclusion from silence: "it never asked", "nobody answered". That is dangerous when
the recording is not complete. So PhreakWatch counts what is missing:

- **Lost packets.** SCTP numbers its packets. When numbers are missing, conclusions from silence become
  notes of level low, which are hidden unless you ask for them with \`--min low\`.
- **Only one direction.** When nothing from our own network can be heard for an hour, the rules that
  need an answer keep quiet, and the report says that the recording holds only one side.
- **Copies.** A tap often sees the same message twice. Copies are counted once.
- **The beginning.** "Never seen before" means nothing in the first six hours of a recording.

## Exceptions

Some partners really do send odd things. The profile can switch off one rule for one sender:

\`\`\`json
"allow": [{ "rule": "PW-102", "from": "9715", "why": "agreed with the partner, ticket 1234" }]
\`\`\`

\`from\` is how the address of the sender starts. See [PROFILE.md](PROFILE.md).

## Adding a rule

1. Describe it in [src/detect/rules.js](../src/detect/rules.js).
2. Raise it with \`#alert\` in [src/detect/engine.js](../src/detect/engine.js).
3. Add an attack for it to [src/sim/attacks.js](../src/sim/attacks.js), and describe it in
   [ATTACKS.md](ATTACKS.md).
4. Run \`node tools/build-docs.mjs\` and \`npm test\`. The tests play a whole day and fail when the attack
   is not caught, or when anything else raises an alarm.
`;
}

if (process.argv[1]?.endsWith('build-docs.mjs')) writeFileSync(new URL('../docs/DETECTIONS.md', import.meta.url), detections());
