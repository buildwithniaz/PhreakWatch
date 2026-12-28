// One incident, ready to be shown. The website, the terminal, the HTML report and the JSON lines
// all start from this, so they always say the same.

import { adviceFor, reasonsOf } from '../detect/incidents.js';
import { duration } from '../detect/people.js';
import { RULES } from '../detect/rules.js';

const MARK = { before: 'Earlier', attack: 'Attack', result: '', loss: 'Damage' };

/**
 * who: the name of the customer, when somebody knows it.
 * mask: hide most digits of the customer's number and identity, also inside sentences.
 */
export function viewOf(incident, { who, mask = false } = {}) {
  const { victim, attackers, steps } = incident;
  const text = mask ? (t) => clean(hide(t, victim)) : clean;
  const networks = [...new Set(attackers.map((a) => a.network))].map(clean);
  const took = duration(Math.max(1, incident.last - incident.first));
  const customer = who ?? (victim ? phoneNumber(victim.msisdn) || `SIM ${victim.imsi}` : 'no single customer');
  return {
    id: incident.id,
    title: incident.title.replace(/^Stopped: (.)/, (_, first) => first.toUpperCase()),
    severity: incident.severity,
    stopped: incident.stopped,
    first: incident.first,
    last: incident.last,
    took,
    customer: text(mask && victim ? phoneNumber(starred(victim.msisdn)) || `SIM ${starred(victim.imsi)}` : customer),
    imsi: victim ? text(victim.imsi ?? '') : '',
    msisdn: victim ? text(victim.msisdn ?? '') : '',
    networks,
    who: `${sentence(list(networks, 3))}${victim ? ` against ${text(mask ? 'a customer' : customer)}` : ''}, within ${took}`,
    attackers: attackers.map((a) => ({ address: clean(a.address), network: clean(a.network), country: a.country, messages: a.messages })),
    reasons: reasonsOf(incident).map(text),
    steps: steps.map((step) => ({
      time: step.time, packet: step.n, kind: step.blocked ? 'stopped' : step.kind, mark: step.blocked ? 'Stopped' : MARK[step.kind],
      text: text(step.text), from: clean(step.from), times: step.times, until: step.until, rules: step.rules,
    })),
    more: incident.more,
    losses: incident.losses.map((loss) => ({ kind: loss.kind, text: text(loss.text) })),
    advice: adviceFor(incident),
    rules: incident.rules.map((id) => ({ id, title: RULES[id].title, technique: RULES[id].technique })),
    alerts: incident.alerts,
  };
}

/** Text from packets may hold control characters that would confuse a terminal or a reader. */
// eslint-disable-next-line no-control-regex
export const clean = (text) => String(text ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '·');

/** 470995381659547 -> 47099********47 */
const starred = (digits = '') => (digits.length > 7 ? digits.slice(0, 5) + '*'.repeat(digits.length - 7) + digits.slice(-2) : digits);

function hide(text, victim) {
  let result = String(text ?? '');
  for (const id of [victim?.imsi, victim?.msisdn]) if (id) result = result.replaceAll(id, starred(id));
  return result;
}

/** 8801061101203 -> "+880 1061 101203", easier to read. Other numbers only get their plus. */
export function phoneNumber(digits = '') {
  const plain = digits.replace(/^\+/, '');
  return plain && `+${plain.replace(/^(880)([\d*]{4})([\d*]+)$/, '$1 $2 $3')}`;
}

const sentence = (text) => text.replace(/^./, (first) => first.toUpperCase());
export const list = (names, most) => (names.length > most ? `${names.slice(0, most).join(', ')} and ${names.length - most} more` : names.join(', '));

export const plural = (n, one, many = `${one}s`) => `${thousands(n)} ${n === 1 ? one : many}`;
export const thousands = (n) => String(Math.round(n)).replace(/\B(?=(\d{3})+$)/g, ',');

/** "2 incidents in 11,594 messages from 9 hours of traffic: 1 critical, 1 high." */
export function headline(incidents, { messages, first, last }) {
  const count = ['critical', 'high', 'medium', 'low'].map((level) => [level, incidents.filter((i) => i.severity === level).length]).filter(([, n]) => n);
  const seen = `${plural(messages, 'message')} from ${duration(Math.max(1, (last ?? 0) - (first ?? 0)))} of traffic`;
  if (!incidents.length) return `Nothing suspicious in ${seen}.`;
  return `${plural(incidents.length, 'incident')} in ${seen}: ${count.map(([level, n]) => `${n} ${level}`).join(', ')}.`;
}

/** What a reader should know when a capture does not show everything, otherwise nothing. */
export function remarks({ missing, messages, fromOutside }) {
  const notes = [];
  if (missing) {
    const share = (missing / (missing + messages)) * 100;
    notes.push(`${plural(missing, 'signalling packet is', 'signalling packets are')} missing from this capture (${share < 0.1 ? 'less than 0.1' : share.toFixed(1)}%). PhreakWatch is more careful with alarms because of that.`);
  }
  if (messages >= 20 && fromOutside === messages) notes.push('This capture holds only what comes in, not the answers of the home network. Some attacks cannot be recognised that way.');
  if (messages >= 20 && fromOutside === 0) notes.push('Nothing in this capture comes in from another network. Attacks do, so record the links to other operators in both directions.');
  return notes.join(' ');
}

export const SERIOUS = new Set(['high', 'critical']);
const ORDER = ['critical', 'high', 'medium', 'low'];
/** Most serious first, then by time. */
export const bySeverity = (a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.first - b.first;
