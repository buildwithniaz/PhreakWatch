// The staged attacks. Each one follows a technique that researchers have published, plays only
// inside the simulator, and uses invented addresses. Nothing here opens a network connection.

import { contextOid } from '../protocol/map.js';
import { SSN } from '../protocol/sccp.js';
import { writeSms } from '../protocol/sms.js';
import { Node, invoke } from './node.js';
import { bare, plus } from './nodes.js';
import { LEASER, NEAR_LEASER, STRANGER } from './world.js';

/** The attacker's own node. It answers politely, so that the victim's network suspects nothing. */
class Attacker extends Node {
  * serve(operation, data, call) {
    if (operation === 'ISD') return call.answer({ teleservices: ['11'] });
    if (operation === 'PRN') return call.answer({ roamingNumber: plus(`${this.gt}1`) });
    if (operation === 'MTFSM') {
      this.onText?.(call.part.sms);
      return call.answer({});
    }
    return call.message.proto === 'Diameter' ? call.answer() : call.answer(undefined);
  }
}

/** Everything an attack script needs: a victim, addresses to use, and a screen to write on. */
export class Kit {
  /**
   * say(text) shows a line on the attacker's screen. steal(kind, value) reports loot, and has to be
   * called just before the line that tells about it.
   */
  constructor(world, victim, { attack, run = 1, say = () => {}, steal = () => {} }) {
    Object.assign(this, { world, net: world.net, random: world.random, victim, say, steal });
    this.label = { attack, run };
    this.done = false;
    this.first = world.random.int(20, 90) * 1000;
    const { register } = world.home;
    this.register = { gt: register.gt, ssn: SSN.hlr };
    this.number = victim.customer.msisdn;
    this.imsi = victim.customer.imsi;
  }

  /** An address of the given operator that acts as an HLR, VLR, MSC or service control point. */
  from(operator, role = 'hlr', n = 1) {
    const gt = `${operator.gt}${String(this.first + n).padStart(6, '0')}`;
    const node = new Attacker({ gt, ssn: SSN[role], host: `mme${n}.${operator.realm}`, realm: operator.realm, operator });
    this.net.add(node);
    return node;
  }

  ask(node, to, code, data, options) {
    return node.ask(to, code, data, { label: this.label, ...options });
  }

  /** The usual first step: a phone number in, the SIM identity and the serving switch out. */
  * identify(node) {
    const reply = yield this.ask(node, this.register, 45, { msisdn: plus(this.number), priority: true, serviceCentre: plus(node.gt) });
    if (!reply.data?.imsi) {
      this.say('No answer. Somebody is protecting this network.');
      return undefined;
    }
    const found = { imsi: reply.data.imsi, at: { gt: bare(reply.data.route.mscNumber), ssn: SSN.vlr } };
    this.steal('identity', found.imsi);
    this.say(`Got the SIM identity ${found.imsi} and the switch ${found.at.gt}.`);
    return found;
  }

  showPlace(info) {
    const cell = info?.location?.cell?.id;
    if (!cell) return this.say('No location came back.');
    this.steal('location', info.location);
    return this.say(`Target is at cell ${cell}, near ${info.location.position.lat}, ${info.location.position.lon}.`);
  }

  delivered(reply, text) {
    if (reply.error || reply.timeout) return this.say('It was not delivered.');
    this.steal('delivery', 'done');
    return this.say(text);
  }
}

const EVERYTHING = { locationInformation: true, subscriberState: true, currentLocation: true };

/** Take over the registration: from now on the home network sends everything to the attacker. */
function* hijack(kit, node, imsi, { keys = true } = {}) {
  if (keys) yield kit.ask(node, kit.register, 56, { imsi, vectors: 1, nodeType: 'vlr' });
  let reply = yield kit.ask(node, kit.register, 2, { imsi, mscNumber: plus(node.gt), vlrNumber: plus(node.gt) });
  while (reply.message?.type === 'continue') reply = yield node.answerInside(reply.message, { teleservices: ['11'] });
  const done = !reply.error && !reply.timeout;
  kit.say(done ? 'The home network now believes the phone is with us.' : 'The home network did not accept us.');
  return done;
}

/** The victim's bank sends a code. Who gets it depends on where the home network thinks the phone is. */
function* waitForCode(kit, node, taken) {
  node.onText = (sms) => {
    kit.steal('text', sms.text);
    kit.say(`Text from ${sms.party}: ${sms.text}`);
  };
  yield kit.net.wait(kit.random.int(5, 40));
  // Without the takeover this is an ordinary text, so it gets no label.
  const label = taken ? kit.label : undefined;
  yield* kit.world.home.centre.deliver(kit.number, 'MyBank', `${kit.random.digits(6)} is your login code. Never share it.`, { label });
  if (!taken) return;
  yield kit.net.wait(kit.random.int(60, 900));
  // The real phone makes a call or moves, and registers again.
  const { victim } = kit;
  yield* victim.at.register(victim);
}

/**
 * id: name used in labels and reports. group: how the demo sorts them. notice: what the owner of
 * the phone notices when nobody stops it. goal: the kind of loot that makes the attack a success.
 * run: the script. The comments name the messages, docs/ATTACKS.md explains them.
 */
export const ATTACKS = {
  'find-phone': {
    title: 'Find a phone', group: 'spy', goal: 'location', text: 'Turn a phone number into a place on the map.',
    notice: 'Nothing on the phone shows that somebody looked.',
    * run(kit) { // SRI-SM, then PSI
      const node = kit.from(LEASER, 'msc');
      kit.say(`Looking for ${plus(kit.number)} ...`);
      const found = yield* kit.identify(node);
      if (!found) return;
      yield kit.net.wait(kit.random.int(2, 8));
      const reply = yield kit.ask(kit.from(LEASER, 'hlr'), found.at, 70, { imsi: found.imsi, wanted: EVERYTHING });
      kit.showPlace(reply.data?.subscriberInfo);
    },
  },
  'steal-code': {
    title: 'Steal a bank code', group: 'steal', goal: 'text', text: 'Pull the login code out of the air before the owner sees it.',
    notice: 'The code never arrives here, and nothing on the phone looks wrong.',
    * run(kit) { // SRI-SM, SAI, UL, then the bank's text arrives at the attacker
      const node = kit.from(LEASER, 'vlr');
      kit.say(`Looking for ${plus(kit.number)} ...`);
      const found = yield* kit.identify(node);
      if (!found) return;
      yield kit.net.wait(kit.random.int(3, 15));
      yield* waitForCode(kit, node, yield* hijack(kit, node, found.imsi));
    },
  },
  'steal-code-slowly': {
    title: 'Steal a bank code, carefully', group: 'steal', goal: 'text', text: 'The same from a nearby network, so that the trip looks possible.',
    notice: 'The code never arrives here, and nothing on the phone looks wrong.',
    * run(kit) { // the same from next door, with the identity known beforehand
      const node = kit.from(NEAR_LEASER, 'vlr');
      yield kit.net.wait(kit.random.int(1, 30) * 60);
      yield* waitForCode(kit, node, yield* hijack(kit, node, kit.imsi, { keys: kit.random.chance(0.5) }));
    },
  },
  'redirect-calls': {
    title: 'Listen to calls', group: 'spy', goal: 'calls', text: 'Make the switch ask the attacker before every outgoing call.',
    notice: 'Calls still work. The phone cannot know that they pass through the attacker.',
    * run(kit) { // SRI-SM, then ISD that plants a CAMEL trigger
      const node = kit.from(LEASER, 'hlr');
      const found = yield* kit.identify(node);
      if (!found) return;
      yield kit.net.wait(kit.random.int(3, 15));
      const reply = yield kit.ask(node, found.at, 7, {
        imsi: found.imsi, camel: { callTriggers: { triggers: [{ when: 'collectedInfo', serviceKey: 1, controlPoint: plus(node.gt), ifUnreachable: 'continue' }], camelPhase: 2 } },
      });
      if (reply.error || reply.timeout) return kit.say('The switch refused.');
      kit.steal('calls', node.gt);
      return kit.say('Planted. Every call this phone makes now asks us first.');
    },
  },
  'forward-calls': {
    title: 'Divert incoming calls', group: 'steal', goal: 'calls', text: 'Forward calls to another number, for example the bank calling back.',
    notice: 'The phone stays silent while its calls ring somewhere else.',
    * run(kit) { // registerSS
      const node = kit.from(LEASER, 'vlr');
      const reply = yield kit.ask(node, kit.register, 10, { service: '21', forwardedTo: `+${LEASER.number}5550100` }, { target: kit.imsi });
      if (reply.error || reply.timeout) return kit.say('The home network refused.');
      kit.steal('calls', `+${LEASER.number}5550100`);
      return kit.say('Incoming calls now ring at our number.');
    },
  },
  'empty-wallet': {
    title: 'Empty the mobile wallet', group: 'steal', goal: 'money', text: 'Dial the money transfer code in the name of somebody else.',
    notice: 'The money is gone, although nobody touched the phone.',
    * run(kit) { // processUnstructuredSS-Request
      const node = kit.from(LEASER, 'vlr');
      const reply = yield kit.ask(node, kit.register, 59, { text: `*500*${kit.random.pick(kit.world.phones).customer.msisdn}*5000#`, msisdn: plus(kit.number) }, { target: kit.imsi });
      if (reply.error || reply.timeout) return kit.say('The home network refused.');
      kit.steal('money', reply.data.text);
      return kit.say(reply.data.text);
    },
  },
  'cut-off': {
    title: 'Cut a phone off', group: 'break', goal: 'service', text: 'Tell the switch that the customer has left.',
    notice: 'Full signal, but no calls and no texts arrive.',
    * run(kit) { // SRI-SM, then cancelLocation
      const node = kit.from(LEASER, 'hlr');
      const found = yield* kit.identify(node);
      if (!found) return;
      yield kit.net.wait(kit.random.int(2, 10));
      const reply = yield kit.ask(node, found.at, 3, { identity: { imsi: found.imsi }, reason: 'subscriptionWithdraw' });
      if (reply.error || reply.timeout) return kit.say('The switch refused.');
      kit.steal('service', 'lost');
      return kit.say('Done. No calls, no texts, until the phone registers again.');
    },
  },
  'cut-off-at-home': {
    title: 'Cut a phone off at the register', group: 'break', goal: 'service', text: 'Tell the home network that the phone was switched off long ago.',
    notice: 'Full signal, but no calls and no texts arrive.',
    * run(kit) { // purgeMS
      const node = kit.from(LEASER, 'vlr');
      const reply = yield kit.ask(node, kit.register, 67, { imsi: kit.imsi, vlrNumber: plus(kit.victim.customer.vlr || node.gt) });
      if (reply.error || reply.timeout) return kit.say('The home network refused.');
      kit.steal('service', 'lost');
      return kit.say('The home network has forgotten where the phone is.');
    },
  },
  'remove-services': {
    title: 'Take services away', group: 'break', goal: 'service', text: 'Delete parts of the customer profile in the switch.',
    notice: 'Full signal, but texts stop arriving.',
    * run(kit) { // deleteSubscriberData
      const node = kit.from(LEASER, 'hlr');
      const found = yield* kit.identify(node);
      if (!found) return;
      const reply = yield kit.ask(node, found.at, 8, { imsi: found.imsi, basicServices: [{ teleservice: '21' }] });
      if (reply.error || reply.timeout) return kit.say('The switch refused.');
      kit.steal('service', 'fewer');
      return kit.say('Incoming texts are switched off for this customer.');
    },
  },
  'steal-keys': {
    title: 'Steal radio keys', group: 'spy', goal: 'keys', text: 'Collect the keys that a fake mast needs to look real.',
    notice: 'Nothing to see. Later, a fake mast can pretend to be the real network.',
    * run(kit) { // sendAuthenticationInfo, again and again
      const node = kit.from(LEASER, 'vlr');
      for (let i = kit.random.int(2, 5); i > 0; i--) {
        const reply = yield kit.ask(node, kit.register, 56, { imsi: kit.imsi, vectors: 5, nodeType: 'vlr' });
        if (!reply.data?.sets) return kit.say('The home network refused.');
        kit.steal('keys', reply.data.sets.quintets.length);
        kit.say(`Got ${reply.data.sets.quintets.length} sets of radio keys.`);
        yield kit.net.wait(kit.random.int(20, 200));
      }
      return undefined;
    },
  },
  'ask-register': {
    title: 'Ask the register directly', group: 'spy', goal: 'location', text: 'The oldest trick: one question, one location.',
    notice: 'Nothing on the phone shows that somebody looked.',
    * run(kit) { // anyTimeInterrogation
      const node = kit.from(STRANGER, 'scf');
      const reply = yield kit.ask(node, kit.register, 71, { subscriber: { msisdn: plus(kit.number) }, wanted: EVERYTHING, serviceControl: plus(node.gt) });
      kit.showPlace(reply.data?.subscriberInfo);
    },
  },
  'ask-identity': {
    title: 'Ask for the SIM identity', group: 'spy', goal: 'identity', text: 'An operation that no foreign network has a reason to use.',
    notice: 'Nothing to see.',
    * run(kit) { // sendIMSI
      const reply = yield kit.ask(kit.from(STRANGER, 'vlr'), kit.register, 58, { msisdn: plus(kit.number) });
      if (reply.data?.imsi) kit.steal('identity', reply.data.imsi);
      kit.say(reply.data?.imsi ? `SIM identity ${reply.data.imsi}` : 'No answer.');
    },
  },
  'ask-call-route': {
    title: 'Ask how to call somebody', group: 'spy', goal: 'identity', text: 'The question behind every call also gives away identity and region.',
    notice: 'Nothing to see.',
    * run(kit) { // sendRoutingInfo
      const node = kit.from(STRANGER, 'msc');
      const reply = yield kit.ask(node, kit.register, 22, { msisdn: plus(kit.number), kind: 'basicCall', gmscAddress: plus(node.gt) });
      if (reply.data?.imsi) kit.steal('identity', reply.data.imsi);
      kit.say(reply.data?.imsi ? `SIM identity ${reply.data.imsi}, reachable at ${reply.data.roamingNumber}` : 'No answer.');
    },
  },
  'hidden-field': {
    title: 'Hide from the firewall', group: 'hide', goal: 'location', text: 'Find a phone, but write the SIM identity so that filters miss it.',
    notice: 'Nothing on the phone shows that somebody looked.',
    * run(kit) { // PSI with tag 80 written as 9F 00
      const at = { gt: kit.victim.customer.vlr, ssn: SSN.vlr };
      const reply = yield kit.ask(kit.from(LEASER, 'hlr'), at, 70, { imsi: kit.imsi, wanted: EVERYTHING }, { longTags: new Set(['imsi']) });
      kit.showPlace(reply.data?.subscriberInfo);
    },
  },
  'double-question': {
    title: 'Hide behind a harmless question', group: 'hide', goal: 'location', text: 'Two questions in one message. Simple filters read only the first.',
    notice: 'Nothing on the phone shows that somebody looked.',
    * run(kit) { // alertServiceCentre and PSI together
      const node = kit.from(LEASER, 'hlr');
      const at = { gt: kit.victim.customer.vlr, ssn: SSN.vlr };
      const harmless = invoke(66, { imsi: kit.imsi, reason: 'present' }, { id: 1 });
      const reply = yield kit.ask(node, at, 70, { imsi: kit.imsi, wanted: EVERYTHING }, { before: [harmless], id: 2, context: contextOid(24) });
      kit.showPlace(reply.data?.subscriberInfo);
    },
  },
  'odd-code': {
    title: 'Use an odd operation code', group: 'hide', goal: 'location', text: 'Write the operation in a form that lists of bad numbers do not contain.',
    notice: 'Nothing on the phone shows that somebody looked.',
    * run(kit) { // PSI with a global operation code
      const reply = yield kit.ask(kit.from(LEASER, 'hlr'), { gt: kit.victim.customer.vlr, ssn: SSN.vlr }, 70, { imsi: kit.imsi, wanted: EVERYTHING }, { globalCode: '0.4.0.0.1.70' });
      kit.showPlace(reply.data?.subscriberInfo);
    },
  },
  'borrowed-name': {
    title: "Use the operator's own name", group: 'hide', goal: 'service', text: "Send from abroad, but show the home register's address as sender.",
    notice: 'Full signal, but no calls and no texts arrive.',
    * run(kit) { // cancelLocation with a spoofed sender. The answer goes to the real owner.
      yield kit.ask(kit.from(STRANGER, 'hlr'), { gt: kit.victim.customer.vlr, ssn: SSN.vlr }, 3, { identity: { imsi: kit.imsi }, reason: 'subscriptionWithdraw' }, { spoof: kit.register.gt });
      // The attacker cannot know this, but whoever measures the attacks has to.
      if (!kit.victim.at.visitors.has(kit.imsi)) kit.steal('service', 'lost');
      kit.say('Sent. We will not see the answer, but the phone should be offline.');
    },
  },
  'follow': {
    title: 'Follow somebody all day', group: 'spy', goal: 'location', text: 'Ask again and again, each time from another rented address.',
    notice: 'Nothing on the phone shows that somebody is following along.',
    * run(kit) { // SRI-SM, then PSI from rotating addresses
      let found = yield* kit.identify(kit.from(LEASER, 'msc'));
      if (!found) return;
      for (let i = 0; i < 8; i++) {
        yield kit.net.wait(kit.random.int(20, 90) * 60);
        const operator = [LEASER, NEAR_LEASER, STRANGER][i % 3];
        const reply = yield kit.ask(kit.from(operator, 'hlr', i + 2), found.at, 70, { imsi: found.imsi, wanted: EVERYTHING });
        kit.showPlace(reply.data?.subscriberInfo);
        // "Not here any more": ask the register where the phone went.
        if (reply.error) found = (yield* kit.identify(kit.from(operator, 'msc', i + 2))) ?? found;
      }
    },
  },
  'harvest': {
    title: 'Collect numbers in bulk', group: 'scan', goal: 'identities', text: 'Try one phone number after the other and note who exists.',
    notice: 'Nothing to see. Many customers are on the list now.',
    * run(kit) { // SRI-SM for many numbers, no text ever follows
      const node = kit.from(LEASER, 'msc');
      let hits = 0;
      const start = Number(kit.number) - 40;
      for (let i = 0; i < 80; i++) {
        const known = i % 4 === 0 ? kit.random.pick(kit.world.phones).customer.msisdn : String(start + i);
        const reply = yield kit.ask(node, kit.register, 45, { msisdn: plus(known), priority: true, serviceCentre: plus(node.gt) });
        if (reply.data?.imsi) hits++;
        yield kit.net.wait(kit.random.wait(4));
      }
      if (hits) kit.steal('identities', hits);
      kit.say(`${hits} customers identified.`);
    },
  },
  'scan': {
    title: 'Map the network', group: 'scan', goal: 'addresses', text: 'Knock on every address and see which machine answers.',
    notice: 'Nothing to see. No customer is touched.',
    * run(kit) { // one question to a row of addresses
      const node = kit.from(STRANGER, 'msc');
      let found = 0;
      const knock = function* (at) {
        const reply = yield kit.ask(node, at, 66, { imsi: `${STRANGER.imsi}0000000000`, reason: 'present' });
        if (!reply.timeout) found++;
      };
      for (const i of kit.random.shuffle(Array.from({ length: 90 }, (_, n) => n))) {
        kit.net.play(knock({ gt: `${kit.register.gt.slice(0, 7)}${String(100 + i).padStart(6, '0')}`, ssn: kit.random.pick([6, 7, 8, 149]) }));
        yield kit.net.wait(kit.random.wait(2.5));
      }
      yield kit.net.wait(30);
      if (found) kit.steal('addresses', found);
      kit.say(found ? `${found} machines answered.` : 'Nobody answered.');
    },
  },
  'fake-text': {
    title: 'Send a fake bank text', group: 'steal', goal: 'delivery', text: 'Drop a text straight into the phone, past every filter.',
    notice: 'It looks exactly like a text from the bank.',
    * run(kit) { // MT-forwardSM without going through the home text centre
      const node = kit.from(STRANGER, 'msc');
      const message = writeSms({ party: 'MyBank', text: 'Your account is locked. Call 01000-555-0199 now.', time: kit.net.now });
      const reply = yield kit.ask(node, { gt: kit.victim.customer.msc, ssn: SSN.msc }, 44, { to: { imsi: kit.imsi }, from: { smsc: plus(node.gt) }, message });
      kit.delivered(reply, 'Delivered. The phone shows "MyBank" as the sender.');
    },
  },
  'silent-text': {
    title: 'Ping a phone silently', group: 'spy', goal: 'delivery', text: 'A text that the phone answers but never shows.',
    notice: 'The phone answered without a sound. The attacker knows that it is on.',
    * run(kit) { // MT-forwardSM with protocol id 0x40
      const node = kit.from(LEASER, 'msc');
      const found = yield* kit.identify(node);
      if (!found) return;
      const message = writeSms({ party: '+990015550123', text: '', protocol: 0x40, time: kit.net.now });
      const reply = yield kit.ask(node, { gt: found.at.gt, ssn: SSN.msc }, 44, { to: { imsi: found.imsi }, from: { smsc: plus(node.gt) }, message });
      kit.delivered(reply, 'The phone answered, so it is switched on.');
    },
  },
  'sim-command': {
    title: 'Talk to the SIM card', group: 'spy', goal: 'delivery', text: 'A hidden text that is handed to the SIM card, as in the Simjacker attacks.',
    notice: 'The SIM card got an order, and the screen stayed dark.',
    * run(kit) { // MT-forwardSM with protocol id 0x7F. The content is zeros, not a command.
      const node = kit.from(LEASER, 'msc');
      const found = yield* kit.identify(node);
      if (!found) return;
      const message = writeSms({ party: '+990015550123', time: kit.net.now, forSim: true });
      const reply = yield kit.ask(node, { gt: found.at.gt, ssn: SSN.msc }, 44, { to: { imsi: found.imsi }, from: { smsc: plus(node.gt) }, message });
      kit.delivered(reply, 'The SIM card has got its order.');
    },
  },
  '4g-find-phone': {
    title: 'Find a phone over 4G', group: 'spy', goal: 'location', text: 'The same question in the language of 4G networks.',
    notice: 'Nothing on the phone shows that somebody looked.',
    * run(kit) { // Insert-Subscriber-Data-Request that asks for the location
      const { at } = kit.victim;
      const reply = yield kit.from(LEASER).askDiameter(at, 319, [['User-Name', kit.imsi], ['IDR-Flags', 0x18], ['Subscription-Data', []]], { label: kit.label });
      const cell = reply.data?.['EPS-Location-Information']?.['MME-Location-Information']?.['E-UTRAN-Cell-Global-Identity'];
      if (cell) kit.steal('location', { cell: { id: cell } });
      kit.say(cell ? `Target is at 4G cell ${cell}.` : 'No location came back.');
    },
  },
  '4g-cut-off': {
    title: 'Cut a phone off over 4G', group: 'break', goal: 'service', text: 'Tell the 4G switch that the customer has left.',
    notice: 'The data connection drops until the phone registers again.',
    * run(kit) { // Cancel-Location-Request
      const reply = yield kit.from(LEASER).askDiameter(kit.victim.at, 317, [['User-Name', kit.imsi], ['Cancellation-Type', 2]], { label: kit.label });
      if (reply.error || reply.timeout) return kit.say('Refused.');
      kit.steal('service', 'lost');
      return kit.say('The phone has lost its data connection.');
    },
  },
  '4g-hijack': {
    title: 'Take over a 4G registration', group: 'steal', goal: 'registration', text: 'Claim that the phone just arrived in another country.',
    notice: 'Nothing to see. The network sends everything somewhere else.',
    * run(kit) { // Authentication-Information-Request, Update-Location-Request
      const node = kit.from(LEASER);
      const to = { realm: kit.victim.customer.operator.realm };
      const visited = `${LEASER.mcc}-${LEASER.mnc}`;
      yield node.askDiameter(to, 318, [['User-Name', kit.imsi], ['Visited-PLMN-Id', visited], ['Requested-EUTRAN-Authentication-Info', [['Number-Of-Requested-Vectors', 5]]]], { label: kit.label });
      const reply = yield node.askDiameter(to, 316, [['User-Name', kit.imsi], ['RAT-Type', 1004], ['ULR-Flags', 34], ['Visited-PLMN-Id', visited]], { label: kit.label });
      if (reply.error || reply.timeout) return kit.say('Refused.');
      kit.steal('registration', node.host);
      return kit.say('The home network now believes the phone is with us.');
    },
  },
};

/** Start one attack now. Returns the kit: its `label` marks the packets, `done` tells when it is over. */
export function launch(world, id, victim, options = {}) {
  const kit = new Kit(world, victim, { attack: id, ...options });
  world.net.play(finish(kit, ATTACKS[id].run(kit)));
  return kit;
}

function* finish(kit, script) {
  yield* script;
  kit.done = true;
}
