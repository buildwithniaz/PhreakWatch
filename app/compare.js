// "What simple filters miss": the measured results of tools/evaluate.mjs as a table.

import { ATTACKS } from '../src/sim/attacks.js';
import { thousands } from '../src/report/view.js';
import { COMPARISON } from './comparison.js';
import { h } from './dom.js';

const WAYS = [
  ['list', 'Forbidden list', 'Blocks operations that never belong between networks'],
  ['home', 'List and home check', 'Also checks that sensitive questions come from the home network'],
  ['full', 'PhreakWatch', 'Also remembers where phones are and what came before'],
];

function cell(share) {
  if (share === 1) return h('td', { class: 'caught' }, 'Caught');
  if (share === 0) return h('td', { class: 'missed' }, 'Missed');
  return h('td', { class: 'missed' }, `${Math.round(share * 100)}% caught`);
}

export function comparison(container) {
  const { runs, attacks, messages, quiet } = COMPARISON;
  const ids = Object.keys(ATTACKS);
  const total = (way) => ids.filter((id) => COMPARISON[way][id] === 1).length;
  container.replaceChildren(
    h('table', { class: 'compare' },
      h('thead', null, h('tr', null, h('td'), WAYS.map(([way, name, about]) => h('th', { scope: 'col' }, h('b', null, name), h('strong', null, `${total(way)} of ${ids.length}`), h('small', null, about))))),
      h('tbody', null, ids.map((id) => h('tr', null, h('th', { scope: 'row' }, ATTACKS[id].title), WAYS.map(([way]) => cell(COMPARISON[way][id])))))),
    h('p', { class: 'small' },
      `Measured with ${attacks} attacks (each kind ${runs} times) hidden in ${thousands(messages)} messages that were never used while the rules were written. In ${thousands(quiet.messages)} more messages without attacks, PhreakWatch raised ${quiet.wrong || 'no'} false ${quiet.wrong === 1 ? 'alarm' : 'alarms'}. This is simulated traffic: a real network will bring surprises. Commercial firewalls do more than these two simple filters. `,
      h('a', { href: 'https://github.com/buildwithniaz/PhreakWatch/blob/main/docs/ACCURACY.md' }, 'How it was measured')),
  );
}
