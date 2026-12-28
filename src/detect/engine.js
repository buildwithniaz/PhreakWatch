// The detection engine. It reads decoded messages in order and answers for each one: fine, or an
// alert with the reasons in plain words. The same code runs behind a capture file, a live link,
// the simulator and the website. It uses packet time only, so a recording gives the same result
// as live traffic, and every list has a limit, so a flood of junk cannot fill the memory.

import { BoundedMap } from '../lib/bounded.js';
import { OPERATIONS, SERVICES } from '../protocol/map.js';
import { Incidents } from './incidents.js';
import { People, duration, impossible, thousands, tripTo } from './people.js';
import { RULES, useOf } from './rules.js';
import { Timers } from './timers.js';
import { describe, lossFrom, oddity } from './words.js';

const MINUTE = 60;
const HOUR = 3600;
const DAY = 86400;

const ANSWER_TIME = 30; // seconds until a question counts as unanswered
const TEXT_TIME = 60; // a text normally follows its route question within seconds
const KEYS_TIME = 90; // a registration normally follows its key question within seconds
const COPY_TIME = 10; // a message seen again within this time is the same one, captured twice
const WINDOW = 10 * MINUTE; // for counting lookups and dead addresses
const BULK = 12; // lookups without a text before it counts as collecting
const SCAN = 8; // dead addresses before it counts as a scan
const DEAF = 5; // unanswered questions in a row before we doubt that we can hear our own side
const MOST = 5000; // entries in any one list

/** Subsystem numbers of machines that serve phones: VLR, MSC and SGSN. */
const SWITCHES = new Set([7, 8, 149]);
/** Machines that ask for keys although they do not serve the phone, for example for calls over Wi-Fi. */
const NOT_SWITCHES = new Set(['sCSCF', 'bsf', 'gan-aaa', 'wlan-aaa']);

/** Points for things that are odd about a registration. 40 is worth an alert, 60 is worth a block. */
const POINTS = { travel: 100, agreement: 100, otherSwitch: 60, lookedUp: 40, noKeys: 30, newNetwork: 20, newSwitch: 15 };
const ALERT = 40;
const BLOCK = 60;

export class Engine {
  #open; // running conversations
  #senders; // address block -> counters
  #machines; // addresses that have shown to be real: ours, and switches abroad
  #routes; // identity given out for a text -> the question that asked for it
  #visited = new Set(); // networks where our customers have registered
  #strangers; // incidents about people we keep no other record of
  #latest; // messages of the last seconds, to recognise copies
  #timers = new Timers();
  #gapAt = -Infinity; // when packets were last missing from the capture
  #heardUs = -Infinity; // when a machine of our own network last said something
  #ignored = []; // questions from outside that got no answer since then
  #lookups = 0; // answered ones
  #keys = 0;

  /**
   * profile     a Profile
   * enforce     true when a "block" verdict really stops the message (firewall mode)
   * onAlert     called with (alert), onIncident with (incident) on every change
   * warmUp      seconds of traffic to watch before "never seen before" means anything
   */
  constructor(profile, {
    enforce = false, onAlert = () => {}, onIncident = () => {}, warmUp = 6 * HOUR, customers = 200000, conversations = 100000,
  } = {}) {
    Object.assign(this, { profile, enforce, onAlert, warmUp });
    this.people = new People(customers);
    this.incidents = new Incidents({ onChange: onIncident });
    this.#open = new BoundedMap(conversations);
    this.#senders = new BoundedMap(20000);
    this.#machines = new BoundedMap(50000);
    this.#routes = new BoundedMap(50000);
    this.#strangers = new BoundedMap(20000);
    this.#latest = new BoundedMap(20000);
    this.start = undefined;
    this.now = 0;
    this.stats = { messages: 0, fromOutside: 0, copies: 0, alerts: 0, blocked: 0, missing: undefined };
  }

  /**
   * Look at one message. Returns { verdict: 'allow' | 'block', alerts, check }.
   * `check` is set when only paging the phone can show whether the sender tells the truth, see
   * confirm().
   */
  inspect(m) {
    if (m.time > this.now) this.now = m.time;
    this.start ??= this.now;
    this.#timers.run(this.now);
    const copy = this.#copyOf(m);
    if (copy) return copy;
    if (m.missing > (this.stats.missing ?? 0)) this.#gapAt = this.now;
    this.stats.missing = m.missing;
    const sender = this.profile.networkOf(m.from);
    const outside = this.profile.cameFromOutside(m, sender);
    const cx = { m, sender, outside, forged: outside && sender.home, address: m.from.gt || m.from.host || '', found: [], asks: [], check: undefined };
    this.stats.messages++;
    if (outside) this.stats.fromOutside++;
    else if (cx.address) {
      this.#machines.set(cx.address, true);
      this.#heardUs = this.now;
      if (this.#ignored.length) this.#ignored = [];
    }

    const talk = m.dtid ? this.#open.get(keyOf(m, m.to, m.dtid)) : undefined;
    if (m.type === 'returned') this.#returned(m);
    else {
      for (const part of m.parts) if (part.kind === 'invoke' && cx.asks.length < 50) cx.asks.push(this.#ask(part, m, talk ?? cx, outside));
      if (outside) this.#checkOutside(cx, talk);
      else for (const ask of cx.asks) this.#learnInside(ask, m, talk);
    }

    const blocked = this.enforce && cx.found.some((alert) => alert.block);
    if (cx.found.length) this.#report(cx, blocked);
    if (!blocked) this.#follow(cx, talk);
    const verdict = cx.found.some((alert) => alert.block) ? 'block' : 'allow';
    if (m.raw) this.#latest.set(`${cx.address}/${m.otid}/${m.dtid}`, { time: this.now, raw: m.raw, verdict, check: cx.check });
    return { verdict, alerts: cx.found, check: blocked ? undefined : cx.check };
  }

  /**
   * A tap often sees the same message twice, on both sides of a relay. Counting it twice would
   * make harmless traffic look like an attack. Every byte must be the same, so nobody can use
   * this to slip a different message past the rules.
   */
  #copyOf(m) {
    if (!m.raw) return undefined;
    const known = this.#latest.get(`${m.from.gt || m.from.host || ''}/${m.otid}/${m.dtid}`);
    if (!known || this.now - known.time > COPY_TIME || known.raw.length !== m.raw.length || !known.raw.every((byte, i) => byte === m.raw[i])) return undefined;
    this.stats.copies++;
    return { verdict: known.verdict, alerts: [], check: known.check };
  }

  get warm() {
    return this.now - this.start >= this.warmUp;
  }

  /**
   * Some captures hold only what comes in, because the answers take another cable. Then our own
   * network seems to be silent, and rules that draw a conclusion from silence have to keep quiet.
   */
  get oneWay() {
    return this.#ignored.length >= DEAF && this.now - this.#heardUs > HOUR;
  }

  /** One question of a message: what it is used for and which customer it is about. `talk` is what came before. */
  #ask(part, m, talk, outside) {
    const d = part.data;
    const use = useOf(part);
    let imsi = d.imsi ?? d.subscriber?.imsi ?? d.identity?.imsi ?? d.identity?.both?.imsi ?? d.to?.imsi ?? '';
    let msisdn = d.msisdn ?? d.subscriber?.msisdn ?? d.MSISDN ?? (use === 'text' ? '' : d.from?.msisdn) ?? '';
    msisdn = msisdn.replace('+', '');
    imsi ||= m.target;
    // Follow-up questions do not repeat who the conversation is about.
    const first = talk.asks.find((ask) => ask.imsi || ask.msisdn);
    if (first && !imsi && !msisdn) ({ imsi, msisdn } = first);
    else if (first && !imsi && !outside && use === 'profile') imsi = first.imsi;
    if (!imsi && !msisdn) imsi = talk.target ?? '';
    const about = imsi ? this.profile.networkOfImsi(imsi) : msisdn ? this.profile.networkOfNumber(msisdn) : undefined;
    const person = about?.home ? this.people.get(imsi, msisdn, !outside) : undefined;
    return { part, id: part.id, use, imsi, msisdn, about, person, outside, alerts: [], done: false };
  }

  // ---- messages from other networks ----------------------------------------------------

  #checkOutside(cx, talk) {
    const { m, asks } = cx;
    const opens = !['continue', 'end', 'abort'].includes(m.type);
    const toUs = this.profile.isForUs(m.to);
    // Only messages that reach our network or concern our customers are ours to judge.
    const ours = toUs || asks.some((ask) => ask.about?.home) || cx.forged;
    if (ours && opens) this.#checkDisguise(cx);
    for (const ask of asks) {
      if (!toUs && !ask.about?.home) continue; // passing through, not our business
      // Questions inside a conversation that we started are welcome, if they come from the home of that customer.
      if (talk && !talk.outside && talk.asks[0]?.about && this.profile.same(cx.sender, talk.asks[0].about)) continue;
      if (!opens && !talk) continue; // we missed the start of this conversation
      this.#checkAsk(cx, ask);
    }
    if (toUs && m.type === 'begin' && !cx.found.length) this.#checkScanner(cx);
  }

  /** Whoever was caught trying our addresses gets no answers for an hour. Partners do: our customers may be there. */
  #checkScanner(cx) {
    const s = this.#senders.get(blockOf(cx.address));
    if (!s || s.scanningUntil <= this.now || cx.sender.partner || this.#visited.has(cx.sender.id)) return;
    this.#alert(cx, 'PW-601', undefined, [`The same sender has just tried ${s.dead.size} addresses of our network that do not exist.`], { crowd: true });
  }

  /** Is the message itself built in an odd way? */
  #checkDisguise(cx) {
    const { m, asks } = cx;
    const [ask] = asks;
    if (cx.forged) {
      this.#alert(cx, 'PW-501', ask, [`The message came in over a link from another network, but its sender ${cx.address} is one of our own addresses.`]);
    }
    if (m.broken && !m.cut) this.#alert(cx, 'PW-505', ask, [`It cannot be read: ${m.broken}.`]);

    const notes = (...codes) => m.notes.filter((note) => codes.includes(note.code)).map(oddity);
    const hidden = notes('long-tag', 'misplaced', 'repeated', 'reserved');
    if (hidden.length) this.#alert(cx, 'PW-502', ask, hidden.slice(0, 3));
    const lacking = notes('missing', 'unreadable');
    if (lacking.length && !hidden.length && !m.cut) this.#alert(cx, 'PW-505', ask, lacking.slice(0, 3));

    // The old way to dial a service code really does use two operations: number 54 opens it.
    const different = new Set(asks.filter((a) => a.part.code !== 54).map((a) => a.part.code));
    if (different.size > 1) {
      this.#alert(cx, 'PW-503', asks.at(-1), [`It holds ${asks.length} questions: ${asks.map((a) => a.part.name).join(' and ')}.`]);
    }
    const service = m.context && SERVICES[m.context.number];
    if (m.type === 'unidirectional' && ask) this.#alert(cx, 'PW-504', ask, ['It is marked as a one-way message. Real equipment always opens a conversation for this.']);
    if (m.oddService || (m.context && !(service?.[2] >= m.context.version))) {
      this.#alert(cx, 'PW-504', ask, [`It opens the service ${m.oddService ?? `${m.context.number}, version ${m.context.version}`}, which does not exist here.`]);
    }
    for (const a of asks) {
      const allowed = OPERATIONS[a.part.code]?.contexts ?? [];
      if (a.part.global) this.#alert(cx, 'PW-504', a, [`Operation ${a.part.name} is written with a long worldwide number. Real equipment uses the short one.`]);
      else if (service && allowed.length && !allowed.includes(m.context.number)) {
        this.#alert(cx, 'PW-504', a, [`Operation ${a.part.name} does not belong to the service "${service[0]}".`]);
      }
    }
  }

  /** May this sender ask this about this customer? */
  #checkAsk(cx, ask) {
    const { use, about } = ask;
    const from = cx.forged ? 'another network, under our own name' : cx.sender.name;
    const outsiders = `Only machines inside our own network use ${ask.part.name || 'this operation'}. This one came from ${from}.`;
    if (use === 'ask') return this.#alert(cx, 'PW-101', ask, [outsiders]);
    if (use === 'identify') return this.#alert(cx, 'PW-102', ask, [outsiders]);
    if (use === 'internal') return this.#alert(cx, 'PW-103', ask, [outsiders]);

    if (!about && use !== 'report') {
      if (ask.part.short === 'RESET' || ask.part.short === 'RSR') return this.#checkReset(cx, ask);
      if (use === 'text' && ask.part.data.to && !ask.part.data.to.imsi) return this.#checkText(cx, ask); // to a short number of our switch
      if (cx.found.some((alert) => alert.rule === 'PW-505')) return undefined;
      return this.#alert(cx, 'PW-505', ask, [`${ask.part.name} must say which customer it is about, but no identity could be found in it.`]);
    }

    const rule = { locate: 'PW-201', profile: 'PW-202', detach: 'PW-203', push: 'PW-204' }[use];
    if (rule) {
      if (!cx.forged && this.profile.same(cx.sender, about)) return undefined; // the home network of a visitor
      const whose = about.home ? 'our own customer' : `a customer of ${about.name}`;
      const because = [`The question is about ${whose}, so only ${about.home ? 'we' : 'that network'} may ask it. It came from ${from}.`];
      const control = ask.part.data.camel?.callTriggers?.triggers?.[0]?.controlPoint;
      if (control) because.push(`From now on the switch would ask ${control} before every call this phone makes.`);
      return this.#alert(cx, rule, ask, because, control ? { severity: 'critical' } : undefined);
    }

    if (use === 'text') return this.#checkText(cx, ask);
    if (!ask.person) return undefined; // the rest is about our own customers only
    if (use === 'register' || use === 'keys') return this.#checkArrival(cx, ask);
    if (use === 'act' || use === 'leave') return this.#checkPresence(cx, ask);
    if (use === 'lookup') return this.#checkLookup(cx, ask);
    return undefined;
  }

  /** "My register has restarted, please register everybody again." True only from that register. */
  #checkReset(cx, ask) {
    const named = ask.part.data.hlrNumber;
    if (!named || (!cx.forged && this.profile.same(this.profile.networkOfAddress(named), cx.sender))) return;
    this.#alert(cx, 'PW-204', ask, [`It says that the register ${named} has restarted, but it came from ${cx.sender.name}.`]);
  }

  /** A network says that our customer is there now, or asks for the keys to let them in. */
  #checkArrival(cx, ask) {
    const { m, sender } = cx;
    const { person, use } = ask;
    if (cx.forged) return; // says that it comes from us, which is an alert of its own
    if (use === 'keys') this.#keys++;
    const here = person.visit?.network === sender;
    if (here && use === 'keys') return;
    const reasons = [];
    let score = 0;
    let rule = 'PW-303';
    const add = (points, text) => {
      score += points;
      reasons.push(text);
    };

    const trip = here ? null : tripTo(person.seen, sender.country, this.now);
    if (!here && this.profile.partners.length && !sender.partner) {
      rule = 'PW-302';
      add(POINTS.agreement, `There is no roaming agreement with ${sender.name}.`);
    }
    if (impossible(trip)) {
      rule = 'PW-301';
      add(POINTS.travel, `The phone was in ${trip.from.name} ${duration(trip.seconds)} ago. ${sender.country.name} is at least ${thousands(trip.km)} km away.`);
    }

    if (use === 'register') {
      const d = ask.part.data;
      const claimed = d.vlrNumber ?? d.sgsnNumber;
      const named = claimed ? this.profile.networkOfAddress(claimed)
        : d['Visited-PLMN-Id'] ? this.profile.networkOfImsi(d['Visited-PLMN-Id'].replace('-', '')) : sender;
      if (!this.profile.same(named, sender)) add(POINTS.otherSwitch, `It came from ${sender.name}, but it names a switch of ${named.name}.`);
      if (!here) {
        const earlier = person.trail.findLast((t) => t.waiting && !t.told && t.network === sender && !t.followed && this.now - t.time < DAY);
        if (earlier) add(POINTS.lookedUp, `The same network asked for the route to this customer ${duration(this.now - earlier.time)} before, and never sent a text.`);
        if (this.warm && this.#keys > 20 && !person.keys.has(sender.id) && this.now - this.#gapAt > 10) add(POINTS.noKeys, 'It never asked for the keys that a real switch needs to let a phone in.');
        if (this.warm && this.#visited.size && !this.#visited.has(sender.id)) add(POINTS.newNetwork, `None of our customers has ever registered at ${sender.name} before.`);
        else if (this.warm && this.#visited.has(sender.id) && !this.#machines.has(cx.address)) add(POINTS.newSwitch, `The switch ${cx.address} has never been seen before.`);
      }
    }

    ask.arrival = { network: sender, node: cx.address, since: this.now, last: this.now, n: m.n, score, reasons, texts: [], calls: 0 };
    if (score >= ALERT) {
      const severity = use === 'keys' ? 'high' : score >= 100 ? 'critical' : score >= BLOCK ? 'high' : 'medium';
      this.#alert(cx, rule, ask, reasons, { severity, block: score >= BLOCK });
    }
    // Not certain enough to refuse: the firewall can page the phone to be sure.
    if (score < BLOCK && !here && !person.visit) cx.check = { imsi: ask.imsi, at: person.at ?? '', ask };
    if (use === 'register') {
      const keys = person.keys.get(sender.id);
      if (keys) person.keys.set(sender.id, { times: 0, last: this.now }); // now they are used, whatever comes of it
    } else if (score < BLOCK) this.#checkKeys(cx, ask);
  }

  /** Keys are asked for and then used within seconds. Keys that are never used were collected. */
  #checkKeys(cx, ask) {
    const { person } = ask;
    const { sender } = cx;
    const record = person.keys.get(sender.id) ?? { times: 0, last: 0 };
    if (this.now - record.last > DAY) record.times = 0;
    record.times++;
    record.last = this.now;
    person.keys.set(sender.id, record);
    if (record.times >= 3) {
      this.#alert(cx, 'PW-304', ask, [`${sender.name} asked for keys ${record.times} times within a day, but the customer never registered there.`], { severity: 'high' });
      return;
    }
    const about = { ...cx, found: [] };
    this.#timers.after(this.now, KEYS_TIME, () => {
      if (person.keys.get(sender.id) !== record || person.visit?.network === sender || person.rogue?.network === sender) return;
      if (record.told || this.#gapAt > record.last) return; // the registration may be among the lost packets
      record.told = true;
      this.#alert(about, 'PW-304', ask, [`${sender.name} got keys for this customer, but no registration followed.`], { block: false });
      this.#report(about, false);
    });
  }

  /** Something is done in the name of a customer. Is the customer there? */
  #checkPresence(cx, ask) {
    const { person } = ask;
    const { sender } = cx;
    if (person.visit?.network === sender && !cx.forged) {
      person.visit.last = this.now;
      person.seen = { network: sender, country: sender.country, time: this.now };
      return undefined;
    }
    if (this.now - (person.served.get(sender.id) ?? -Infinity) < DAY) return undefined; // late news from the last place
    const place = person.visit?.network ?? person.seen?.network;
    if (!place && sender.partner) {
      // First time we hear of this customer: believe it. Later messages will show, or a firewall pages the phone.
      ask.arrival = person.visit = { network: sender, node: cx.address, since: this.now, last: this.now, n: cx.m.n, score: 0, reasons: [], texts: [], calls: 0 };
      if (!this.oneWay) person.seen = { network: sender, country: sender.country, time: this.now }; // otherwise nothing could correct it later
      const imsi = ask.imsi || person.imsi;
      if (imsi) cx.check = { imsi, at: '', ask };
      return undefined;
    }
    const because = [place
      ? `The customer is registered ${place.home ? 'in our own network' : `at ${place.name}`}, not at ${sender.name}.`
      : `We have never seen this customer at ${sender.name}, and there is no agreement with that network.`];
    const doubt = this.#mayBeThere(person, sender);
    if (doubt) return this.#alert(cx, 'PW-305', ask, [...because, doubt], { severity: 'low', block: false });
    return this.#alert(cx, 'PW-305', ask, because, costly(ask.part) ? { severity: 'critical' } : undefined);
  }

  /** Did the customer perhaps register there, and we could not see it? Returns the reason to think so. */
  #mayBeThere(person, network) {
    const gaps = this.stats.missing !== 0;
    if (gaps && this.now - (person.keys.get(network.id)?.last ?? -Infinity) < 7 * DAY) {
      return 'But this network asked for the keys of the customer before, so the registration may be missing from the capture.';
    }
    if (!person.imsi && (gaps || this.oneWay)) return 'But we know this customer only by the phone number, and registrations show only the identity.';
    return '';
  }

  /** "Which switch serves this number?" Normal before every text, but also how attacks begin. */
  #checkLookup(cx, ask) {
    const { sender, m } = cx;
    const s = this.#sender(cx);
    if (s.numbers.size < MOST) s.numbers.add(ask.msisdn || ask.imsi);
    s.unanswered = this.now;
    ask.lookup = { use: 'lookup', time: this.now, n: m.n, network: sender, address: cx.address, text: describe(ask), followed: false, sender: s };
    this.people.note(ask.person, ask.lookup);
    if (s.collectingUntil > this.now) this.#bulk(cx, ask, s);
  }

  /** A route was given out. Real text centres send the text right away. */
  #watchForText(lookup, cx, ask) {
    const s = lookup.sender;
    this.#timers.after(this.now, TEXT_TIME, () => {
      if (lookup.followed || s.since > lookup.time) return;
      s.lost++;
      this.#judgeBulk({ ...cx, found: [] }, ask, s);
    });
  }

  #judgeBulk(cx, ask, s) {
    if (s.lost < BULK || s.lost < s.numbers.size * 0.6 || s.collectingUntil > this.now) return;
    s.collectingUntil = this.now + HOUR;
    this.#bulk(cx, ask, s);
    this.#report(cx, false);
  }

  #bulk(cx, ask, s) {
    this.#alert(cx, 'PW-401', ask, [`It asked for the route to ${s.numbers.size} numbers within ${duration(WINDOW)}. For ${Math.min(s.lost, s.numbers.size)} of them no text followed, or the number did not exist.`], { crowd: true });
  }

  /** A text for a phone in our network that comes straight from another network. */
  #checkText(cx, ask) {
    const { sms, data } = ask.part;
    const { sender } = cx;
    if (!ask.about) {
      // Perhaps addressed by a short number that only our switch understands, so we cannot tell whose phone it is.
      const hidden = sms?.forSim ? 'PW-404' : sms?.silent ? 'PW-403' : '';
      const because = data.to?.lmsi ? 'The phone is named only by a short number of our own switch (LMSI).' : 'It does not say which phone it is for.';
      if (hidden) this.#alert(cx, hidden, ask, [because], { severity: 'medium', block: false });
      return undefined;
    }
    const fromHome = !cx.forged && this.profile.same(sender, ask.about);
    const lookup = this.#routes.get(ask.imsi);
    const asked = lookup && this.profile.same(lookup.network, sender) && this.now - lookup.time < HOUR;
    const s = this.#sender(cx);
    if (asked) {
      lookup.followed = true;
      s.asked++;
    }

    if (sms?.forSim && !fromHome) {
      return this.#alert(cx, 'PW-404', ask, [`The text is marked for the SIM card, not for the person. Only ${ask.about.home ? 'we' : ask.about.name} may send such texts to this SIM card.`]);
    }
    if (sms?.silent && !fromHome) {
      return this.#alert(cx, 'PW-403', ask, [`Its ${sms.protocol === 0x40 ? 'protocol id is 64' : `coding is ${sms.coding}`}: the phone answers, but shows nothing.`]);
    }
    if (!ask.about.home || asked || this.#lookups < 5 || this.oneWay) return undefined;
    const because = [`${sender.name} never asked for the route to this phone, which every real text centre does first.`];
    const centre = data.from?.smsc;
    if (centre && !this.profile.same(this.profile.networkOfAddress(centre), sender)) {
      because.push(`It names the text centre ${centre} of ${this.profile.networkOfAddress(centre).name}.`);
    }
    const doubt = this.#mayHaveMissed(s);
    s.unasked++;
    if (doubt) return this.#alert(cx, 'PW-402', ask, [...because, doubt], { severity: 'low', block: false });
    return this.#alert(cx, 'PW-402', ask, because);
  }

  /**
   * Some rules draw a conclusion from silence: "it never asked". But real captures lose packets.
   * Returns the reason why a question may have been there although we did not see it.
   */
  #mayHaveMissed(s) {
    const { missing } = this.stats;
    if (s.unasked > 3 + s.asked * 0.2) return ''; // too often for bad luck
    if (this.now - this.#gapAt < 10) return 'But packets are missing from the capture just before this, so the question may be among them.';
    if (this.now - s.unanswered < MINUTE) return 'But a question of this sender got no answer that we could see, so the capture may have lost it.';
    if (missing !== 0 && s.asked >= 5) return `But it asked properly ${s.asked} times before, and this capture ${missing ? 'has gaps' : 'may have gaps'}.`;
    return '';
  }

  // ---- messages from our own machines --------------------------------------------------

  #learnInside(ask, m, talk) {
    const { person, use } = ask;
    if (!person) return;
    const to = this.profile.networkOf(m.to);
    // Our register passes some requests of customers abroad on to other machines of ours. That does
    // not mean that the phone is here, only a switch can say that.
    const bySwitch = m.proto === 'Diameter' || SWITCHES.has(m.from.ssn);
    if (use === 'register' || (use === 'keys' && !NOT_SWITCHES.has(ask.part.data.nodeType)) || (use === 'act' && bySwitch)) this.#atHome(person, use, m);
    if (ask.imsi && ask.msisdn && (use === 'act' || use === 'profile')) this.people.link(ask.imsi, ask.msisdn);
    // Our own network sends a text or a call after the customer. Who receives it?
    const abroad = person.rogue ?? person.visit;
    if (abroad && !to.home && this.profile.same(to, abroad.network) && !talk) ask.follows = abroad;
  }

  /** One of our own switches is serving the phone right now. */
  #atHome(person, use, m) {
    const { visit, rogue } = person;
    const home = this.profile.home;
    if (visit) {
      const back = tripTo({ country: visit.network.country, time: visit.last }, home.country, this.now);
      if (impossible(back)) this.#exposed(person, visit, back);
      person.served.set(visit.network.id, visit.last);
      person.visit = null;
    }
    if (rogue && use === 'register') {
      person.rogue = null;
      this.#result(person.incident, 'result', `The real phone registered with us again after ${duration(this.now - rogue.since)}.`);
    }
    person.seen = { network: home, country: home.country, time: this.now };
    if (m.from.gt) person.at = m.from.gt;
  }

  /** The phone came back faster than anybody can travel, so it was never away. */
  #exposed(person, visit, back) {
    const cx = {
      m: { n: visit.n, time: visit.since, proto: visit.proto ?? 'MAP' }, sender: visit.network, outside: true, address: visit.node, found: [], asks: [],
    };
    const ask = { part: { name: 'updateLocation', short: 'UL', data: { vlrNumber: visit.node } }, use: 'register', imsi: person.imsi, msisdn: person.msisdn, person, alerts: [] };
    this.#alert(cx, 'PW-301', ask, [
      `${duration(back.seconds)} after the last sign from ${visit.network.country?.name}, the phone is back at our own switch. The way back is at least ${thousands(back.km)} km.`,
      'So the phone was never there.', ...visit.reasons,
    ], { block: false });
    if (!cx.found.length) return; // an exception in the profile
    this.#report(cx, false);
    this.incidents.lose(person.incident, 'registration', `The registration was held by ${visit.node} for ${duration(this.now - visit.since)}.`);
    for (const { time, text } of visit.texts) {
      this.incidents.lose(person.incident, 'text', text);
      this.#result(person.incident, 'loss', text, time);
    }
    if (visit.calls) this.incidents.lose(person.incident, 'call', `${visit.calls} incoming ${visit.calls === 1 ? 'call was' : 'calls were'} sent to ${visit.node}.`);
    this.incidents.tell(person.incident);
  }

  // ---- questions and answers -----------------------------------------------------------

  /** Keep the conversation in mind, and see what came of earlier questions. */
  #follow(cx, earlier) {
    const { m, asks, outside } = cx;
    let talk = earlier;
    if (talk) this.#answers(cx, talk);
    if (m.type === 'end' || m.type === 'abort') {
      if (talk) {
        talk.closed = true;
        for (const key of talk.keys) this.#open.delete(key);
      }
      return;
    }
    if (!m.otid) return;
    talk ??= { outside, asks: [], keys: [], closed: false, to: m.to.gt, target: m.target };
    if (talk.asks.length < 50) talk.asks.push(...asks);
    const key = keyOf(m, m.from, m.otid);
    if (!talk.keys.includes(key)) {
      talk.keys.push(key);
      this.#open.set(key, talk);
    }
    if (outside && m.type === 'begin') this.#timers.after(this.now, ANSWER_TIME, () => this.#unanswered(cx, talk));
  }

  #answers(cx, talk) {
    const { m, outside } = cx;
    for (const part of m.parts) {
      if (part.kind === 'invoke') continue;
      const ask = talk.asks.find((a) => a.id === part.id && a.outside !== outside && !a.done) ?? (part.kind === 'reject' ? talk.asks.find((a) => !a.done) : undefined);
      if (ask) this.#outcome(ask, part.kind === 'result', part, cx);
    }
    if (m.type === 'end' || m.type === 'abort') {
      // An empty closing message means "done". A broken-off conversation means the opposite.
      for (const ask of talk.asks) if (!ask.done && ask.outside !== outside) this.#outcome(ask, m.type === 'end', { data: {}, error: m.type === 'abort' ? 'broken off' : '' }, cx);
    }
  }

  #outcome(ask, ok, answer, cx) {
    ask.done = true;
    const { person, use, outside } = ask;
    if (!outside) return this.#ownOutcome(ask, ok, cx);
    if (ask.lookup) this.#lookupOutcome(ask, ok, answer, cx);
    if (ok && ask.arrival && use === 'register') this.#registered(ask);

    for (const alert of ask.alerts) alert.outcome = ok ? 'answered' : answer.error || 'refused';
    const incident = ask.alerts.length ? person?.incident ?? ask.holder?.incident : undefined;
    if (!incident) return undefined;
    const loss = ok ? lossFrom(ask, answer.data) : undefined;
    if (loss) this.incidents.lose(incident, ...loss);
    return this.#result(incident, loss ? 'loss' : 'result', loss ? loss[1] : ok ? 'It was accepted.' : `It was refused: ${answer.error || 'no reason given'}.`);
  }

  /** What our own text centre or register sent after a customer who is, or seems to be, abroad. */
  #ownOutcome(ask, ok, cx) {
    const place = ask.follows;
    if (!ok || !place) return;
    const { person, use, part } = ask;
    // Did we warn about this registration when it came in?
    const warned = person.incident && (place === person.rogue || place.score >= ALERT);
    if (use === 'text' && part.sms?.kind === 'deliver') {
      const text = `A text from ${part.sms.party} (${part.sms.text?.length ?? 0} letters) was delivered to ${cx.address}.`;
      if (warned) {
        this.incidents.lose(person.incident, 'text', text);
        this.#result(person.incident, 'loss', text);
      } else if (place.texts.length < 20) place.texts.push({ time: this.now, text });
    } else if (part.short === 'PRN') {
      if (warned) {
        const text = `An incoming call was sent to ${cx.address}.`;
        this.incidents.lose(person.incident, 'call', text);
        this.#result(person.incident, 'loss', text);
      } else place.calls++;
    }
  }

  #lookupOutcome(ask, ok, answer, cx) {
    const { lookup } = ask;
    const s = lookup.sender;
    this.#lookups++;
    s.unanswered = -Infinity;
    const own = { ...cx, m: { ...cx.m, n: lookup.n, time: lookup.time }, sender: lookup.network, address: lookup.address, outside: true, forged: false, found: [] };
    if (!ok) {
      if (answer.error === 'unknownSubscriber' || answer.error === 'unknownUser') {
        s.lost++;
        this.#judgeBulk(own, ask, s);
      }
      return;
    }
    const { imsi, route } = answer.data;
    if (!imsi) return;
    lookup.answered = true;
    this.#routes.set(imsi, lookup);
    if (!this.profile.data.homeRouting) this.people.link(imsi, ask.msisdn);
    const at = route?.mscNumber ?? route?.second?.mscNumber;
    if (!at) return;
    const place = this.profile.networkOfAddress(at);
    if (place.home) {
      // Texts for customers who are abroad go there directly, so only here we can expect to see one.
      lookup.waiting = true;
      this.#watchForText(lookup, own, ask);
    } else if (!ask.person.seen && !ask.person.visit) {
      // The register knows a customer whom we have not met yet. It does not say since when.
      ask.person.visit = { network: place, node: at.replace('+', ''), since: 0, last: 0, n: 0, score: 0, reasons: [], texts: [], calls: 0 };
    }
  }

  /** The register accepted a registration abroad. */
  #registered(ask) {
    const { person, arrival } = ask;
    const { network } = arrival;
    arrival.since = arrival.last = this.now;
    if (arrival.score >= BLOCK) {
      person.rogue = arrival;
      return;
    }
    if (person.visit?.network === network) {
      person.visit.last = this.now;
      person.visit.node = arrival.node;
    } else {
      if (person.visit) person.served.set(person.visit.network.id, person.visit.last);
      person.visit = arrival;
    }
    person.seen = { network, country: network.country, time: this.now };
    this.#visited.add(network.id);
    this.#machines.set(arrival.node, true);
  }

  /** Nobody answered. For addresses that never spoke, that means nobody lives there. */
  #unanswered(cx, talk) {
    if (talk.closed) return;
    const open = talk.asks.filter((ask) => !ask.done);
    for (const ask of open) ask.done = true;
    if (this.#ignored.length < MOST) this.#ignored.push(...open);
    if (!this.oneWay) {
      for (const ask of open) for (const alert of ask.alerts) alert.outcome ||= 'no answer';
      this.#dead(cx, talk.to);
      return;
    }
    // We hear only one side. Then the best guess is that our register said yes, unless we warned it.
    for (const ask of this.#ignored) this.#assume(ask);
    this.#ignored.length = DEAF;
  }

  #assume(ask) {
    if (ask.use !== 'register' || !(ask.arrival?.score < BLOCK) || ask.assumed) return;
    ask.assumed = true;
    this.#registered(ask);
  }

  #returned(m) {
    // "Could not be delivered" comes back with sender and receiver swapped.
    const sender = this.profile.networkOf(m.to);
    if (sender.home) return;
    this.#dead({ m, sender, outside: true, address: m.to.gt ?? '', found: [], asks: [] }, m.from.gt);
  }

  #dead(cx, address) {
    if (!address || this.#machines.has(address) || !this.profile.networkOfAddress(address).home) return;
    const s = this.#sender(cx);
    if (s.dead.size < MOST) s.dead.add(address);
    if (s.dead.size < SCAN || s.scanningUntil > this.now) return;
    s.scanningUntil = this.now + HOUR;
    const own = { ...cx, found: [] };
    this.#alert(own, 'PW-601', undefined, [`It tried ${s.dead.size} different addresses of our network within ${duration(WINDOW)}, and none of them exists.`], { block: false, crowd: true });
    this.#report(own, false);
  }

  /** Counters for one sender, see blockOf(). */
  #sender(cx) {
    const block = blockOf(cx.address);
    const s = this.#senders.touch(block, () => ({ block, since: this.now, numbers: new Set(), lost: 0, dead: new Set(), collectingUntil: 0, scanningUntil: 0, incident: null, asked: 0, unasked: 0, unanswered: -Infinity }));
    if (this.now - s.since > WINDOW && Math.max(s.collectingUntil, s.scanningUntil) < this.now) {
      s.since = this.now;
      s.numbers.clear();
      s.dead.clear();
      s.lost = 0;
    }
    return s;
  }

  // ---- alerts and incidents ------------------------------------------------------------

  /** options: severity, block (is it certain enough to stop the message), crowd (no single victim) */
  #alert(cx, rule, ask, because, { severity, block = true, crowd = false } = {}) {
    if (this.profile.allowed(rule, cx.address)) return;
    const { m, sender } = cx;
    const alert = {
      rule, title: RULES[rule].title, severity: severity ?? RULES[rule].severity, technique: RULES[rule].technique, time: m.time, n: m.n,
      proto: m.proto, operation: ask?.part.name ?? '', from: cx.address, network: sender.name, country: sender.country?.id ?? '',
      imsi: crowd ? '' : ask?.imsi || ask?.person?.imsi || '', msisdn: crowd ? '' : ask?.msisdn || ask?.person?.msisdn || '',
      because: because.map(sentence), block, blocked: false, outcome: '', incident: 0,
    };
    cx.found.push(alert);
    if (!crowd) ask?.alerts.push(alert);
    Object.defineProperty(alert, 'source', { value: { ask, crowd } }); // not part of reports
  }

  /** Add the alerts of one message to the story they belong to. */
  #report(cx, blocked) {
    if (!cx.found.length) return;
    const { m } = cx;
    const [{ source }] = cx.found;
    const ask = cx.found.find((alert) => alert.source.ask)?.source.ask;
    let holder = source.crowd || !ask ? this.#sender(cx) : ask.person;
    holder ??= this.#strangers.touch(ask.imsi || ask.msisdn || cx.address, () => ({ incident: null }));
    if (ask && !source.crowd) ask.holder = holder;

    if (!this.incidents.running(holder.incident, this.now)) {
      const victim = source.crowd || !(ask?.imsi || ask?.msisdn) ? null : { imsi: ask.imsi || ask.person?.imsi || '', msisdn: ask.msisdn || ask.person?.msisdn || '', network: ask.about?.name ?? this.profile.home.name };
      holder.incident = this.incidents.start(m.time, victim);
      if (ask?.person) this.#earlierSteps(holder.incident, ask.person, cx);
    }
    const { incident } = holder;
    if (incident.victim && ask?.person) {
      incident.victim.imsi ||= ask.person.imsi;
      incident.victim.msisdn ||= ask.person.msisdn;
    }
    this.incidents.attacker(incident, { address: cx.address, network: cx.sender, forged: cx.forged, serious: cx.found.some((alert) => alert.severity !== 'low') });
    this.incidents.step(incident, {
      time: m.time, n: m.n, kind: 'attack', from: cx.address, network: cx.sender.name,
      text: source.crowd ? cx.found[0].title : ask ? describe(ask) : 'Sent a message',
      rules: cx.found.map((alert) => alert.rule), because: cx.found.flatMap((alert) => alert.because), blocked, times: 1,
    });
    for (const alert of cx.found) {
      alert.blocked = blocked && alert.block;
      alert.incident = incident.id;
      if (blocked) alert.outcome = 'blocked';
      this.incidents.count(incident, alert.rule, alert.severity, blocked);
      this.stats.alerts++;
    }
    if (blocked) this.stats.blocked++;
    this.#severalNetworks(cx, incident, ask);
    for (const alert of cx.found) this.onAlert(alert);
    this.incidents.tell(incident);
  }

  /** Questions that looked harmless when they came in belong to the story as well. */
  #earlierSteps(incident, person, cx) {
    for (const t of person.trail) {
      if (t.told || this.now - t.time > DAY || t.followed || (t.answered && !t.waiting) || t.n === cx.m.n || !this.profile.same(t.network, cx.sender)) continue;
      t.told = true; // each question belongs to one story only
      this.incidents.step(incident, { time: t.time, n: t.n, kind: 'before', from: t.address, network: t.network.name, text: t.text, rules: [], because: [], blocked: false, times: 1 });
      if (t.answered) this.incidents.lose(incident, 'identity', 'The identity (IMSI) and the serving switch were given away.');
    }
  }

  /** The same customer attacked from networks that have nothing to do with each other. */
  #severalNetworks(cx, incident, ask) {
    if (!incident.victim || incident.rules.includes('PW-602')) return;
    const serious = incident.attackers.filter((a) => a.serious);
    const networks = new Set(serious.map((a) => a.network));
    if (networks.size < 3) return;
    const before = cx.found.length;
    this.#alert(cx, 'PW-602', ask, [`${serious.length} addresses in ${networks.size} networks went after the same customer within a day.`], { block: false });
    for (const alert of cx.found.slice(before)) {
      alert.incident = incident.id;
      this.incidents.count(incident, alert.rule, alert.severity, false);
      this.stats.alerts++;
    }
  }

  #result(incident, kind, text, time = this.now) {
    if (!incident) return;
    this.incidents.step(incident, { time, n: 0, kind, from: '', network: '', text, rules: [], because: [], blocked: false, times: 1 });
    this.incidents.tell(incident);
  }

  /**
   * For firewalls that can ask back. When inspect() returns `check`, page the phone at the switch
   * `check.at` before you pass the message on. If the phone answers there, the message is false:
   * call this and drop it.
   */
  confirm(m, check) {
    const { ask } = check;
    const { arrival, person, use } = ask;
    const { home } = this.profile;
    const keys = person.keys.get(arrival.network.id);
    if (keys) keys.told = true; // no second alert when no registration follows
    if (person.visit === arrival) person.visit = null;
    person.seen = { network: home, country: home.country, time: this.now };
    person.at = check.at;
    const cx = { m, sender: arrival.network, outside: true, forged: false, address: arrival.node, found: [], asks: [ask] };
    const rule = { register: 'PW-303', keys: 'PW-304' }[use] ?? 'PW-305';
    const because = [`We paged the phone at our own switch ${check.at}, and it answered there.`, ...arrival.reasons];
    this.#alert(cx, rule, ask, because, { severity: rule !== 'PW-305' || costly(ask.part) ? 'critical' : 'high' });
    this.#report(cx, true);
    const talk = this.#open.get(keyOf(m, m.from, m.otid));
    for (const key of talk?.keys ?? []) this.#open.delete(key);
    if (talk) talk.closed = true;
    return { verdict: 'block', alerts: cx.found, check: undefined };
  }
}

/** Forwarding calls and sending money hurt right away. */
const costly = ({ short, data }) => short === 'REGSS' || (short === 'USSD' && /^\*\d+\*\d/.test(data.text ?? ''));

/** Attackers rent addresses in blocks, so neighbours count as one: 1000 numbers, or one Diameter realm. */
const blockOf = (address) => (address.includes('.') ? address.slice(address.indexOf('.') + 1) : address.slice(0, -3));

/** Reasons often begin with the name of a network, and that may be "an unknown network in ...". */
const sentence = (text) => text[0].toUpperCase() + text.slice(1);

/** Diameter sessions have worldwide unique names, SS7 numbers are only unique per sender. */
const keyOf = (m, party, id) => (m.proto === 'Diameter' ? id : `${party.gt}/${id}`);
