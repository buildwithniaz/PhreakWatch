// Single rules and the memory of the engine, with hand-made messages.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Profile, ProfileError } from '../src/detect/profile.js';
import { viewOf } from '../src/report/view.js';
import { PROFILE } from '../src/sim/world.js';
import { HOUR, answer, ask, engineFor, rules } from './helpers/play.js';

const IMSI = '470991234567890';
const MSISDN = '+8801061101203';
const INDIA = '9100000101';
const BRITAIN = '4400000101';
const ATLANTIS = '99000051001';
const DHAKA = '8801099000101';

/** The phone registers at home, so the engine knows where it is. */
function atHome(engine, at = 0) {
  const question = ask(2, { imsi: IMSI, vlrNumber: `+${DHAKA}`, mscNumber: `+${DHAKA}` }, { from: DHAKA, at });
  engine.inspect(question);
  engine.inspect(answer(question, { hlrNumber: '+8801099000001' }, { at }));
}

const register = (from, at) => ask(2, { imsi: IMSI, vlrNumber: `+${from}`, mscNumber: `+${from}` }, { from, at });

test('nobody can be in Dhaka and one hour later in Britain, but in India they can', () => {
  for (const [from, hours, expected] of [[BRITAIN, 1, 'PW-301'], [BRITAIN, 14, undefined], [INDIA, 1, undefined]]) {
    const engine = engineFor();
    atHome(engine);
    assert.equal(rules(engine.inspect(register(from, hours * HOUR)))[0], expected, `${from} after ${hours} h`);
  }
});

test('our own address is only suspicious when it arrives from a neighbour', () => {
  const engine = engineFor();
  const cancel = (src, link) => ask(3, { identity: { imsi: IMSI } }, { from: '8801099000001', to: DHAKA, src, link });
  assert.deepEqual(rules(engine.inspect(cancel('192.0.2.10'))), []);
  assert.ok(rules(engine.inspect(cancel('203.0.113.77'))).includes('PW-501'));
  const byCode = engineFor({ ...PROFILE, outside: { pc: ['4-152-1'] } });
  assert.ok(rules(byCode.inspect(cancel('', { opc: (4 << 11) | (152 << 3) | 1, dpc: 2, ni: 0 }))).includes('PW-501'));
  assert.deepEqual(rules(byCode.inspect(cancel('', { opc: 99, dpc: 2, ni: 0 }))), []);
});

test('a message that the tap sees twice counts once', () => {
  const engine = engineFor();
  const question = ask(71, { subscriber: { imsi: IMSI }, wanted: {}, gsmSCF: `+${ATLANTIS}` }, { from: ATLANTIS });
  assert.equal(engine.inspect(question).alerts.length, 1);
  const again = engine.inspect({ ...question, n: 99999, time: 1 });
  assert.deepEqual([again.verdict, again.alerts.length, engine.stats.copies, engine.stats.messages], ['block', 0, 1, 1]);
  // One changed byte makes it another message, so nobody can hide behind this.
  assert.equal(engine.inspect({ ...question, time: 2, raw: Uint8Array.of(1, 2, 3) }).alerts.length, 1);
});

test('a text without a question before it is an alarm, unless packets are missing', () => {
  const text = (at, missing) => ask(44, { to: { imsi: IMSI }, from: { smsc: `+${BRITAIN}` }, message: '' }, { from: BRITAIN, to: DHAKA, at, missing, ssn: 8 });
  const ready = () => {
    const engine = engineFor();
    atHome(engine);
    // Enough answered questions, so that the engine knows that it can see such questions at all.
    for (let i = 0; i < 6; i++) {
      const question = ask(45, { msisdn: `+88010611012${i}0` }, { from: `9710000010${i}`, at: i });
      engine.inspect(question);
      engine.inspect(answer(question, {}, { error: 'absentSubscriberSM' }));
    }
    return engine;
  };
  assert.equal(ready().inspect(text(100, 0)).alerts[0].severity, 'high');
  const quiet = ready().inspect(text(100, 2));
  assert.deepEqual([quiet.alerts[0].severity, quiet.verdict], ['low', 'allow']);
  // Bad luck does not strike every time: a sender that keeps doing it is reported.
  const engine = ready();
  const levels = [1, 2, 3, 4, 5, 6].map((i) => engine.inspect(text(100 + i, i)).alerts[0].severity);
  assert.deepEqual(levels, ['low', 'low', 'low', 'low', 'high', 'high']);
});

test('whoever tries dead addresses is blocked for an hour, but a partner is only reported', () => {
  const probe = (from, i, at) => ask(66, { imsi: '901700000000000', reason: 'present' }, { from, to: `8801099000${300 + i}`, at });
  for (const [from, expected] of [['99900000101', 'block'], [INDIA, 'allow']]) {
    const engine = engineFor();
    atHome(engine);
    for (let i = 0; i < 10; i++) assert.equal(engine.inspect(probe(from, i, 10 + i)).alerts.length, 0);
    atHome(engine, 60); // time goes on, and our own network can be heard
    assert.deepEqual(engine.incidents.all.map((incident) => incident.rules), [['PW-601']]);
    assert.equal(engine.inspect(probe(from, 20, 70)).verdict, expected, from);
    assert.equal(engine.inspect(probe(from, 21, 3 * HOUR)).verdict, 'allow', 'forgotten later');
  }
});

test('a customer who acts from abroad is an alarm, but only a note when the registration may be lost', () => {
  const dial = (at, missing) => ask(59, { text: '*121#', msisdn: MSISDN }, { from: BRITAIN, at, missing, target: IMSI });
  const keys = (at) => ask(56, { imsi: IMSI, vectors: 1, nodeType: 'vlr' }, { from: BRITAIN, at });
  for (const [askedForKeys, missing, expected] of [[false, 0, 'high'], [true, 0, 'high'], [false, 9, 'high'], [true, 9, 'low'], [true, undefined, 'low']]) {
    const engine = engineFor();
    atHome(engine);
    if (askedForKeys) engine.inspect(keys(20 * HOUR));
    const { alerts, verdict } = engine.inspect(dial(21 * HOUR, missing));
    const [alert] = alerts.filter((a) => a.rule === 'PW-305');
    assert.deepEqual([alert.severity, verdict], [expected, expected === 'low' ? 'allow' : 'block'], `keys ${askedForKeys}, missing ${missing}`);
  }
});

test('a firewall is asked to page the phone when a registration or a request for keys is only odd', () => {
  const nearby = '99700000101';
  for (const [question, rule] of [[register(nearby, 9 * HOUR), 'PW-303'], [ask(56, { imsi: IMSI, vectors: 1, nodeType: 'vlr' }, { from: nearby, at: 9 * HOUR }), 'PW-304']]) {
    const engine = engineFor(PROFILE, { enforce: true });
    atHome(engine);
    const { verdict, check } = engine.inspect(question);
    assert.deepEqual([verdict, check.imsi, check.at], ['allow', IMSI, DHAKA]);
    // The phone answers in Dhaka.
    const { verdict: later, alerts } = engine.confirm(question, check);
    assert.deepEqual([later, alerts[0].rule, alerts[0].severity], ['block', rule, 'critical']);
    assert.match(alerts[0].because[0], /We paged the phone/);
  }
});

test('the first thing we hear of a customer is believed, but a firewall is asked to page the phone', () => {
  const forward = ask(10, { service: '21', forwardedTo: '+990015550100' }, { from: ATLANTIS, at: 60, target: IMSI });
  const engine = engineFor(PROFILE, { enforce: true });
  const { verdict, alerts, check } = engine.inspect(forward);
  assert.deepEqual([verdict, alerts, check.imsi, check.at], ['allow', [], IMSI, '']);
  const [alert] = engine.confirm(forward, { ...check, at: DHAKA }).alerts;
  assert.deepEqual([alert.rule, alert.severity, alert.blocked], ['PW-305', 'critical', true]);
  // Now it is known that the phone is here.
  assert.equal(engine.inspect({ ...forward, n: 9001, time: 120, otid: 'x' }).verdict, 'block');
});

test('two names for one customer do not make an alarm when the link between them cannot be seen', () => {
  const text = (from, at, missing) => ask(46, { to: { smsc: '+8801099000010' }, from: { msisdn: MSISDN }, message: '' }, { from, at, missing });
  for (const [missing, expected] of [[0, 'high'], [undefined, 'low'], [7, 'low']]) {
    const engine = engineFor();
    engine.inspect(text(INDIA, 0, missing));
    const { alerts } = engine.inspect(text(BRITAIN, 30 * HOUR, missing));
    assert.deepEqual(alerts.map((a) => [a.rule, a.severity]), [['PW-305', expected]], `missing ${missing}`);
  }
});

test('networks that belong to no country can be described in the profile', () => {
  const profile = new Profile({ ...PROFILE, places: [{ id: 'X9', name: 'Ocean Liner', calling: ['8839'], mcc: ['991'], lat: 10, lon: 80, radius: 100 }] });
  assert.equal(profile.networkOfAddress('883912345').country.name, 'Ocean Liner');
  for (const places of ['no list', [{ id: 'X9' }], [{ id: 'X9', name: 'n', calling: 'abc', mcc: ['991'], lat: 0, lon: 0 }]]) assert.throws(() => new Profile({ ...PROFILE, places }), ProfileError);
});

test('an exception in the profile silences one rule for one sender', () => {
  const profile = { ...PROFILE, allow: [{ rule: 'PW-101', from: '99000', why: 'agreed' }] };
  const question = () => ask(71, { subscriber: { imsi: IMSI }, wanted: {}, gsmSCF: '+1' }, { from: ATLANTIS });
  assert.deepEqual(rules(engineFor(profile).inspect(question())), []);
  assert.deepEqual(rules(engineFor().inspect(question())), ['PW-101']);
});

test('a flood of invented customers does not push out the real ones', () => {
  const engine = engineFor(PROFILE, { customers: 500, conversations: 500 });
  atHome(engine);
  for (let i = 0; i < 20000; i++) {
    engine.inspect(ask(56, { imsi: `47099${String(i).padStart(10, '0')}`, vectors: 1 }, { from: `9990000${i}`, at: 10 + i / 100 }));
    if (i % 100 === 0) atHome(engine, 10 + i / 100); // phones report every now and then
  }
  assert.ok(engine.people.size <= 500);
  assert.equal(rules(engine.inspect(register(BRITAIN, 300)))[0], 'PW-301', 'it still knows where the phone was');
});

test('a closed incident is finished: what comes next starts a new one', () => {
  const engine = engineFor();
  const question = (at) => ask(70, { imsi: IMSI, wanted: {} }, { from: ATLANTIS, to: DHAKA, at });
  engine.inspect(question(0));
  engine.inspect(question(60));
  assert.equal(engine.incidents.all.length, 1);
  engine.incidents.close(engine.incidents.all[0]);
  engine.inspect(question(120));
  assert.equal(engine.incidents.all.length, 2);
});

test('masked reports hide the customer everywhere but still show the attacker', () => {
  const engine = engineFor();
  atHome(engine);
  engine.inspect(ask(45, { msisdn: MSISDN }, { from: ATLANTIS, at: 5 }));
  engine.inspect(ask(70, { imsi: IMSI, msisdn: MSISDN, wanted: {} }, { from: ATLANTIS, to: DHAKA, at: 9 }));
  const [incident] = engine.incidents.all;
  const open = JSON.stringify(viewOf(incident));
  const masked = JSON.stringify(viewOf(incident, { mask: true }));
  assert.ok(open.includes(IMSI));
  assert.ok(!masked.includes(IMSI) && !masked.includes('8801061101203') && !masked.includes('1061 101203'));
  assert.ok(masked.includes(ATLANTIS) && masked.includes('47099********90'));
});

test('text from packets cannot control the terminal', () => {
  const engine = engineFor();
  engine.inspect(ask(44, { to: { imsi: IMSI }, from: { smsc: '+1' }, message: '' }, { from: ATLANTIS, to: DHAKA, parts: [{ kind: 'invoke', id: 1, code: 44, name: 'mt-forwardSM', short: 'MTFSM', data: { to: { imsi: IMSI } }, sms: { party: '\u001b[2JBank\u202e', forSim: false, silent: true } }] }));
  const view = JSON.stringify(viewOf(engine.incidents.all[0]));
  assert.ok(!/\\u001b|\u001b|\u202e/.test(view), view);
});

test('a profile knows home, partners and strangers, and explains mistakes', () => {
  const profile = new Profile(PROFILE);
  assert.equal(profile.networkOfAddress('8801099000001').home, true);
  assert.equal(profile.networkOfAddress('+9100000101').partner, true);
  assert.equal(profile.networkOfImsi('404991234567890').name, 'Ganga Cellular');
  assert.equal(profile.networkOfAddress('4912345678').name, 'an unknown network in Germany');
  const wrong = [
    [{}, /name/], [{ name: 'x', country: 'ZZ' }, /country/], [{ name: 'x', country: 'BD', imsi: ['47a'] }, /digits/], [{ name: 'x', country: 'BD', imsi: ['470'] }, /addresses/],
    [{ ...PROFILE, outside: { ip: '1.2.3.4' } }, /outside/], [{ ...PROFILE, allow: [{ rule: 'x' }] }, /allow/], [{ ...PROFILE, places: [{ id: 'long' }] }, /places/], [null, /JSON object/],
  ];
  for (const [data, message] of wrong) assert.throws(() => new Profile(data), (error) => error instanceof ProfileError && message.test(error.message));
});
