// What PhreakWatch tells the people who guard the network: one story per attack, not a pile of
// alerts. Also used for captures that visitors check.

import { viewOf } from '../src/report/view.js';
import { h, timeOf } from './dom.js';

/** How many bars of the little meter are filled, so that the level does not depend on colour. */
const METER = { low: 1, medium: 2, high: 3, critical: 4 };

function severity({ stopped, severity: level }) {
  if (stopped) return h('p', { class: 'level stopped' }, h('span', { class: 'tick', 'aria-hidden': 'true' }), 'Stopped');
  return h('p', { class: `level ${level}` },
    h('span', { class: 'meter', 'aria-hidden': 'true' }, [1, 2, 3, 4].map((n) => h('i', { class: n <= METER[level] ? 'on' : '' }))), level[0].toUpperCase() + level.slice(1));
}

const items = (title, texts) => texts.length > 0 && [h('h4', null, title), h('ul', null, texts.map((text) => h('li', null, text)))];

/** `who` is the name of the customer when we know it, `time` writes a time. */
export function storyOf(incident, { who, time = timeOf } = {}) {
  const view = viewOf(incident, { who });
  return h('article', { class: 'story' },
    severity(view),
    h('h3', null, view.title),
    h('p', { class: 'facts' }, view.who),
    items('How it knows', view.reasons.slice(0, 4)),
    h('h4', null, 'What happened'),
    h('ol', { class: 'steps' }, view.steps.map((step) => h('li', { class: `is-${step.kind}` },
      h('time', null, time(step.time)), h('div', null, step.mark && h('b', null, `${step.mark} `), step.text, step.times > 1 && ` (${step.times} times)`))),
    view.more > 0 && h('li', null, h('time'), h('div', null, `and ${view.more} more`))),
    items('What to do now', view.advice.slice(0, 3)),
    h('p', { class: 'rules' }, view.rules.map((rule) => `${rule.id} (${rule.technique})`).join(', ')));
}

export const quiet = (text, detail) => h('div', { class: 'quiet' }, h('p', { class: 'level fine' }, h('span', { class: 'tick', 'aria-hidden': 'true' }), text), h('p', null, detail));
