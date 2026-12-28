// Ways to slip past a reader that looks only at the usual place. Every message here is made of real
// bytes and goes through the decoder first, because that is where things get hidden.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bytes, concat } from '../src/lib/bytes.js';
import { useOf } from '../src/detect/rules.js';
import { realmFor, writeDiameter } from '../src/protocol/diameter.js';
import { OPERATIONS, contextOid } from '../src/protocol/map.js';
import { Decoder, inspect } from '../src/protocol/message.js';
import { writeSccp } from '../src/protocol/sccp.js';
import { writeSms } from '../src/protocol/sms.js';
import { writeTcap } from '../src/protocol/tcap.js';
import { PPID, SctpWriter } from '../src/protocol/transport.js';
import { invoke } from '../src/sim/node.js';
import { engineFor } from './helpers/play.js';

const VICTIM = '470991234567890';
const SWITCH = { gt: '8801099000101', ssn: 8 };
const ATTACKER = { gt: '99000051001', ssn: 8 };
const ETHERNET = 1; // link types
const SCCP = 142;

/** Sends messages one after the other, and returns the rules that each one raised. */
function send(...messages) {
  const engine = engineFor();
  const decoder = new Decoder();
  return messages.map(({ data, link }, n) => decoder.read({ n: n + 1, time: n, link, data }).flatMap((m) => engine.inspect(m).alerts.map((alert) => alert.rule)));
}
const ss7 = (message, parts, { from = ATTACKER, to = SWITCH } = {}) => ({ link: SCCP, data: writeSccp({ to, from }, writeTcap(message, parts))[0] });
const begin = (code, rest) => ({ type: 'begin', otid: '000000a1', context: contextOid(OPERATIONS[code].contexts[0]), ...rest });
const more = { type: 'continue', otid: '000000a1', dtid: '000000b1' };
const reply = (rest) => ss7({ type: 'continue', otid: '000000b1', dtid: '000000a1', accept: true, ...rest }, [], { from: SWITCH, to: ATTACKER });

const harmless = writeSms({ party: 'Weather', text: 'Sunny all day' });
const command = writeSms({ party: '+990015550100', forSim: true });
/** The type of a text sits in the two lowest bits of its first byte. */
const reserved = (text) => concat(bytes(text[0] | 3), text.subarray(1));
const toVictim = (message) => ({ to: { imsi: VICTIM }, from: { smsc: `+${ATTACKER.gt}` }, message });
const toSamePhone = (message) => ({ to: { none: true }, from: { none: true }, message });

test('a text of the reserved type is read like any other, because phones do the same', () => {
  const [plain] = send(ss7(begin(44), [invoke(44, toVictim(command))]));
  const [hidden] = send(ss7(begin(44), [invoke(44, toVictim(reserved(command)))]));
  assert.deepEqual([plain, hidden.toSorted()], [['PW-404'], ['PW-404', 'PW-502']]);
  const { messages: [m], tree } = inspect({ n: 1, time: 0, ...ss7(begin(44), [invoke(44, toVictim(reserved(harmless)))]) });
  assert.equal(m.parts[0].sms.text, 'Sunny all day');
  const [note] = m.notes;
  assert.ok(note.code === 'reserved' && note.at > 0 && note.at < tree.at(-1).end, 'the inspector can point at it');
});

test('the second text of a conversation does not name the phone again, but it is read', () => {
  for (const code of [44, 46]) {
    const rules = send(ss7(begin(44), [invoke(code, { ...toVictim(harmless), more: true })]), reply(), ss7(more, [invoke(code, toSamePhone(command))]));
    assert.deepEqual(rules, [[], [], ['PW-404']], `operation ${code}`);
  }
});

test('a text that makes the phone throw it away is a silent text', () => {
  const discard = writeSms({ party: '+990015550100', text: '' });
  const coding = discard.length - 9; // then seven bytes of time and one of length
  discard[coding] = 0xc0;
  assert.deepEqual(send(ss7(begin(44), [invoke(44, toVictim(discard))])), [['PW-403']]);
  discard[coding] = 0xc8; // "you have voicemail" shows a sign on the phone
  assert.deepEqual(send(ss7(begin(44), [invoke(44, toVictim(discard))])), [[]]);
});

test('a question in the second message of a conversation is judged like one in the first', () => {
  const where = invoke(70, { imsi: VICTIM, wanted: { location: true } });
  assert.deepEqual(send(ss7(begin(70), []), reply(), ss7(more, [where])), [[], [], ['PW-201']]);
  // This one names the customer only in the opening message.
  const menu = invoke(60, { coding: '0f', text: '*1#' });
  assert.deepEqual(send(ss7(begin(60, { target: VICTIM }), []), reply(), ss7(more, [menu])), [[], [], ['PW-204']]);
  const visitor = '404101234567890';
  const theirRegister = { from: { gt: '9100000001', ssn: 6 } };
  const answer = ss7({ type: 'continue', otid: '000000b1', dtid: '000000a1', accept: true }, [], { from: SWITCH, to: theirRegister.from });
  assert.deepEqual(send(ss7(begin(60, { target: visitor }), [], theirRegister), answer, ss7(more, [menu], theirRegister)), [[], [], []], 'but their own register may');
});

test('nobody becomes welcome just because we wrote to them first', () => {
  const open = ss7({ type: 'begin', otid: '000000b1', context: contextOid(25) }, [], { from: SWITCH, to: ATTACKER });
  const where = invoke(70, { imsi: VICTIM, wanted: { location: true } });
  assert.deepEqual(send(open, ss7(more, [where])), [[], ['PW-201']]);
});

test('what the sender says about itself does not make us look away', () => {
  const where = invoke(70, { imsi: VICTIM, wanted: { location: true } });
  for (const ssn of [0, 1, 6, 146, 254]) {
    assert.deepEqual(send(ss7(begin(70), [where], { from: { ...ATTACKER, ssn } })), [['PW-201']], `subsystem ${ssn}`);
  }
  // Prepaid services share the wires. They are talked about in another language, so they are left alone.
  const prepaid = { from: ATTACKER, to: { gt: '8801099000030', ssn: 146 } };
  assert.deepEqual(send(ss7({ ...begin(70), context: '0.4.0.0.1.0.50.1' }, [where], prepaid), ss7(more, [where], prepaid)), [[], []]);
});

test('a service that does not exist, or a message without a conversation, is no hiding place', () => {
  const where = invoke(70, { imsi: VICTIM, wanted: { location: true } });
  for (const context of ['1.2.3', '0.4.0.0.1.0.50.1', '0.4.0.0.1.0.49.3', '0.4.0.0.1.0.28.9']) {
    const [rules] = send(ss7({ ...begin(70), context }, [where]));
    assert.deepEqual([rules.includes('PW-201'), rules.includes('PW-504')], [true, true], context);
  }
  const oneWay = ss7(begin(70), [where]);
  const tag = oneWay.data.indexOf(0x62, 30); // the first byte of the conversation layer
  oneWay.data[tag] = 0x61;
  assert.deepEqual(send(oneWay).map((rules) => rules.toSorted()), [['PW-201', 'PW-504']]);
});

test('texts over 4G are opened too', () => {
  const realm = 'signal.atlantis.example';
  const wire = new SctpWriter({ src: bytes(203, 0, 113, 10), dst: bytes(192, 0, 2, 20), sport: 3868, dport: 3868, tag: 1 });
  const text = (message) => ({ link: ETHERNET, data: wire.frames(writeDiameter({ code: 8388646, hop: 1 }, [
    ['Session-Id', 's;1;1'], ['Origin-Host', `smsc.${realm}`], ['Origin-Realm', realm], ['Destination-Realm', realmFor('470', '99')], ['User-Name', VICTIM], ['SM-RP-UI', message],
  ]), PPID.diameter)[0] });
  assert.deepEqual(send(text(command)), [['PW-404']]);
  assert.deepEqual(send(text(reserved(command))).map((rules) => rules.toSorted()), [['PW-404', 'PW-502']]);
});

test('no operation about our customer passes unseen', () => {
  // These are allowed: they only report how the delivery of a text went.
  const reports = Object.entries(OPERATIONS).filter(([, { name, short }]) => useOf({ short: short ?? name, name, data: {} }) === 'report').map(([code]) => +code);
  assert.deepEqual(reports, [47, 49, 63, 64]);
});
