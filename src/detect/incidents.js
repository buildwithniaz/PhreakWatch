// Turns single alerts into stories. An operator does not want fourteen alerts, but one answer:
// who was attacked, by whom, step by step, what was lost and what to do now.

import { RULES, worse } from './rules.js';

const QUIET = 86400; // after a day without news the next alert starts a new incident
const MAX_STEPS = 60;

/** What was lost, most serious first, and how an incident with that loss is called. */
const LOSSES = {
  text: 'Text messages stolen',
  money: 'Wallet code dialled by an attacker',
  calls: 'Outgoing calls sent through an attacker',
  call: 'Incoming call sent to an attacker',
  forwarding: 'Incoming calls diverted',
  registration: 'Registration taken over',
  location: 'Phone located',
  keys: 'Radio keys given away',
  service: 'Customer cut off',
  injected: 'Fake or hidden text delivered',
  identity: 'Customer identity given away',
};

export class Incidents {
  #serial = 0;
  all = [];

  /** onChange(incident) is called whenever an incident is new or has news. */
  constructor({ limit = 2000, onChange = () => {} } = {}) {
    this.limit = limit;
    this.onChange = onChange;
  }

  running(incident, now) {
    return Boolean(incident) && !incident.closed && now - incident.last < QUIET;
  }

  /** Somebody has dealt with it. Whatever comes next starts a new incident. */
  close(incident) {
    incident.closed = true;
  }

  /** `victim` is null when the attack was not aimed at one customer. */
  start(time, victim) {
    const incident = {
      id: ++this.#serial, title: '', severity: 'low', first: time, last: time, victim, attackers: [], steps: [], more: 0, losses: [],
      rules: [], alerts: 0, blocked: 0, stopped: false, closed: false,
    };
    this.all.push(incident);
    if (this.all.length > this.limit) this.all.shift();
    return incident;
  }

  /** kind: 'before' (looked harmless at the time), 'attack', 'result' or 'loss'. */
  step(incident, step) {
    const { steps } = incident;
    const same = steps.findLast((s) => s.kind === step.kind);
    if (same && same.text === step.text && same.from === step.from && same.blocked === step.blocked && same.rules.join() === step.rules.join()) {
      same.times++;
      same.until = step.time;
      same.because = step.because;
      incident.last = Math.max(incident.last, step.time);
      return same;
    }
    if (steps.length >= MAX_STEPS) {
      incident.more++;
      return undefined;
    }
    // Questions that were harmless at the time are added later, so keep the order by time.
    let i = steps.length;
    while (i > 0 && steps[i - 1].time > step.time) i--;
    steps.splice(i, 0, step);
    incident.first = Math.min(incident.first, step.time);
    incident.last = Math.max(incident.last, step.time);
    return step;
  }

  attacker(incident, { address, network, forged, serious }) {
    const known = incident.attackers.find((a) => a.address === address);
    if (known) Object.assign(known, { messages: known.messages + 1, serious: known.serious || serious });
    else if (incident.attackers.length < 50) {
      incident.attackers.push({ address, network: forged ? 'a forged address' : network.name, country: forged ? '' : network.country?.id ?? '', messages: 1, serious });
    }
  }

  count(incident, rule, severity, blocked) {
    incident.alerts++;
    if (blocked) incident.blocked++;
    if (!incident.rules.includes(rule)) incident.rules.push(rule);
    incident.severity = worse(incident.severity, severity);
  }

  lose(incident, kind, text) {
    if (!incident.losses.some((l) => l.kind === kind && l.text === text)) {
      if (incident.losses.length < 50) incident.losses.push({ kind, text });
      incident.severity = worse(incident.severity, kind === 'identity' ? 'high' : 'critical');
    }
  }

  /** Call after every change: gives the incident its name and tells whoever listens. */
  tell(incident) {
    const kinds = Object.keys(LOSSES).filter((kind) => incident.losses.some((l) => l.kind === kind));
    const [main] = [...incident.rules].sort((a, b) => rank(b) - rank(a));
    const stopped = incident.blocked > 0 && !kinds.some((kind) => kind !== 'identity');
    incident.title = stopped ? `Stopped: ${lower(RULES[main].title)}` : kinds.length ? LOSSES[kinds[0]] : RULES[main]?.title ?? '';
    incident.stopped = stopped;
    this.onChange(incident);
  }
}

const rank = (id) => ['low', 'medium', 'high', 'critical'].indexOf(RULES[id].severity) * 1000 - Number(id.slice(3));
const lower = (title) => title[0].toLowerCase() + title.slice(1);

/** Why PhreakWatch is sure. Reasons that differ only in a number are given once. */
export function reasonsOf(incident) {
  const seen = new Map();
  for (const step of incident.steps) {
    if (step.kind !== 'attack') continue;
    for (const reason of step.because) {
      const pattern = reason.replace(/\d+/g, '0');
      if (!seen.has(pattern)) seen.set(pattern, reason);
    }
  }
  return [...seen.values()];
}

/** What to do now, without repeating anything. */
export function adviceFor(incident) {
  return [...new Set(incident.rules.map((id) => RULES[id].advice))];
}
