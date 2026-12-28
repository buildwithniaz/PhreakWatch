// Compares PhreakWatch with Wireshark, value by value.
//
//   node test/oracle/oracle.mjs make DIR     writes DIR/oracle.pcapng (simulated traffic and every attack)
//   node test/oracle/oracle.mjs fields DIR   prints the options for tshark (DIR/names.txt: the fields it knows)
//   node test/oracle/oracle.mjs check DIR    compares DIR/wireshark.tsv with our own reading
//   (add a file name to check another capture, for example one of Wireshark's own test captures)
//
// test/oracle/run.sh does all three steps when tshark is installed.

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { readCapture, writeCapture } from '../../src/capture/capture.js';
import { toHex } from '../../src/lib/bytes.js';
import { CELL } from '../../src/lib/schema.js';
import { Decoder } from '../../src/protocol/message.js';
import { ATTACKS, launch } from '../../src/sim/attacks.js';
import { World } from '../../src/sim/traffic.js';

const START = Date.UTC(2026, 0, 5, 6) / 1000;

/** Collect every value in a nested object that `pick` accepts. */
function collect(value, pick, out = []) {
  if (value instanceof Uint8Array || value === null) return out;
  if (typeof value === 'object') {
    for (const [key, inner] of Object.entries(value)) {
      const found = typeof inner === 'object' ? undefined : pick(key, inner);
      if (found !== undefined) out.push(found);
      collect(inner, pick, out);
    }
  }
  return out;
}

const map = (get) => (m) => (m.proto === 'MAP' ? get(m) : []);
const diameter = (name) => (m) => (m.proto === 'Diameter' ? collect(m.parts[0].data, (k, v) => (k === name ? String(v) : undefined)) : []);
const noColons = (v) => v.replaceAll(':', '');

/** [Wireshark's field (all names it had), how we get the same values, how to clean up Wireshark's spelling] */
const FIELDS = [
  ['mtp3.opc', map((m) => [m.link.opc])],
  ['mtp3.dpc', map((m) => [m.link.dpc])],
  ['m3ua.protocol_data_ni', map((m) => (m.src ? [m.link.ni] : []))], // no address: the capture is not from an IP network
  ['sccp.calling.digits', map((m) => [m.from.gt])],
  ['sccp.called.digits', map((m) => [m.to.gt])],
  ['sccp.calling.ssn', map((m) => [m.from.ssn])],
  ['sccp.called.ssn', map((m) => [m.to.ssn])],
  ['tcap.otid', map((m) => (m.otid ? [m.otid] : [])), noColons],
  ['tcap.dtid', map((m) => (m.dtid ? [m.dtid] : [])), noColons],
  ['tcap.application_context_name tcap.aarq_application_context_name tcap.aare_application_context_name tcap.audt_application_context_name', map((m) => (m.context ? [`0.4.0.0.1.0.${m.context.number}.${m.context.version}`] : []))],
  ['gsm_old.localValue', map((m) => m.parts.filter((p) => p.code !== undefined && !p.global).map((p) => p.code))],
  ['e212.imsi', (m) => [...collect(m.parts, (k, v) => (k === 'imsi' || k === 'User-Name' ? v : undefined)), ...(m.proto === 'MAP' && m.target ? [m.target] : [])]],
  ['e164.msisdn', (m) => collect(m.parts, (k, v) => (k === 'MSISDN' ? v : typeof v === 'string' && /^\+\d+$/.test(v) ? v.slice(1) : undefined))],
  ['gsm_map.ussd_string', map((m) => collect(m.parts, (k, v) => (k === 'text' ? v : undefined)).filter(() => ![44, 46].includes(m.parts[0].code))), (v) => v.replace(/(\\r|\r)$/, '')],
  ['gsm_sms.sms_text', map((m) => m.parts.filter((p) => p.sms && !p.sms.forSim && p.sms.text).map((p) => p.sms.text))],
  ['gsm_sms.tp-pid', map((m) => m.parts.filter((p) => p.sms?.protocol !== undefined).map((p) => p.sms.protocol))],
  ['gsm_map.cellGlobalIdOrServiceAreaIdFixedLength', map((m) => collect(m.parts, (k, v) => (k === 'id' && /^\d+-/.test(v) ? toHex(CELL.write(v)) : undefined))), noColons],
  ['gsm_map.ms.rand', map((m) => collect(m.parts.map((p) => p.data.sets), (k, v) => (k === 'rand' ? v : undefined))), noColons],
  ['gsm_old.rand', map((m) => collect(m.parts.map((p) => p.data.triplets), (k, v) => (k === 'rand' ? v : undefined))), noColons],
  ['diameter.cmd.code', (m) => (m.proto === 'Diameter' ? [m.parts[0].code] : [])],
  ['diameter.Session-Id', diameter('Session-Id')],
  ['diameter.Origin-Host', diameter('Origin-Host')],
  ['diameter.Origin-Realm', diameter('Origin-Realm')],
  ['diameter.Destination-Host', diameter('Destination-Host')],
  ['diameter.Destination-Realm', diameter('Destination-Realm')],
  ['diameter.Result-Code', diameter('Result-Code')],
  ['diameter.Experimental-Result-Code', diameter('Experimental-Result-Code')],
  ['diameter.IDR-Flags', diameter('IDR-Flags')],
];

function make(dir) {
  const packets = [];
  const world = new World({ seed: 2026, start: START, customers: 150, tap: (p) => packets.push(p) });
  world.start({ pace: 3 });
  Object.keys(ATTACKS).forEach((id, i) => {
    world.net.after(600 + i * 300, () => launch(world, id, world.random.pick(world.phones.filter((p) => p.on && p.at.home))));
  });
  // Two answers that are rare on a normal day: keys for an old 2G switch, and "unknown customer" in 4G.
  const { register } = world.home;
  const [old] = world.operators.get('irrawaddy').switches;
  world.net.play((function* rare() {
    yield world.net.wait(900);
    yield old.ask({ gt: register.gt, ssn: 6 }, 56, { $form: 'imsi', imsi: world.phones[0].customer.imsi });
    yield old.askDiameter({ realm: register.realm }, 316, [['User-Name', '470990000000000'], ['RAT-Type', 1004], ['ULR-Flags', 34], ['Visited-PLMN-Id', '414-99']]);
  })());
  world.net.run(START + 12 * 3600);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'oracle.pcapng'), writeCapture(packets));
  console.log(`${packets.length} packets written to ${join(dir, 'oracle.pcapng')}`);
}

/** Wireshark renames a field now and then. Ask only for names that this version knows, but never leave a field out. */
function fields(dir) {
  const known = new Set(readFileSync(join(dir, 'names.txt'), 'utf8').split(/\s+/));
  const wanted = ['frame.number', '_ws.malformed', ...FIELDS.map(([names]) => names)].flatMap((names) => {
    const found = names.split(' ').filter((name) => known.has(name));
    if (!found.length) throw new Error(`this version of Wireshark has no field ${names}`);
    return found;
  });
  console.log(wanted.map((name) => `-e ${name}`).join(' '));
}

function check(dir, file = 'oracle.pcapng') {
  const decoder = new Decoder();
  const ours = new Map();
  for (const packet of readCapture(readFileSync(join(dir, file)))) {
    const [message] = decoder.read(packet);
    if (message) ours.set(packet.n, message);
  }
  const [header, ...lines] = readFileSync(join(dir, 'wireshark.tsv'), 'utf8').split('\n').filter(Boolean).map((line) => line.split('\t'));
  const cell = (cells, names) => names.split(' ').map((name) => cells[header.indexOf(name)]).filter(Boolean).join('\x1f');
  let bad = 0;
  let odd = 0;
  let messages = 0;
  const table = Object.fromEntries(FIELDS.map(([name]) => [name.split(' ')[0], { compared: 0, different: 0 }]));
  for (const cells of lines) {
    const n = cell(cells, 'frame.number');
    const m = ours.get(Number(n));
    if (m?.parts.some((p) => p.global)) {
      odd++; // one of our staged attacks: Wireshark does not try to read operation codes in this form
      continue;
    }
    if (cell(cells, '_ws.malformed')) {
      console.log(`packet ${n}: Wireshark calls it malformed`);
      bad++;
    }
    if (!m) {
      // The first pieces of a cut message carry no complete message for either program.
      if (cell(cells, 'gsm_old.localValue diameter.cmd.code')) {
        console.log(`packet ${n}: Wireshark sees a message, we do not`);
        bad++;
      }
      continue;
    }
    messages++;
    FIELDS.forEach(([name, get, clean = (v) => v]) => {
      const theirs = cell(cells, name).split('\x1f').filter(Boolean).map((v) => clean(v)).sort();
      const mine = get(m).map(String).sort();
      const row = table[name.split(' ')[0]];
      row.compared += Math.max(theirs.length, mine.length);
      if (theirs.join('|') !== mine.join('|')) {
        row.different++;
        if (bad++ < (process.env.SHOW ?? 25)) {
          const what = m.parts.map((p) => `${p.kind} ${p.name || p.error}`).join(', ');
          console.log(`packet ${n} (${what}) ${name}\n  Wireshark: ${theirs.join(' | ')}\n  ours:      ${mine.join(' | ')}`);
        }
      }
    });
  }
  console.table(table);
  const total = Object.values(table).reduce((sum, row) => sum + row.compared, 0);
  console.log(`${lines.length} packets, ${messages} messages, ${total} values compared, ${bad} differences (${odd} deliberately odd message left out)`);
  const idle = Object.entries(table).filter(([, row]) => !row.compared).map(([name]) => name);
  if (idle.length) console.log(`never compared: ${idle.join(', ')}`);
  if (bad || idle.length) process.exit(1);
}

// `node --test` starts every file in this folder. This one needs tshark, so it only acts when it is asked to.
const [step, dir = 'oracle-output', file] = process.env.NODE_TEST_CONTEXT ? ['skip'] : process.argv.slice(2);
if (step === 'skip') { /* nothing to do */ }
else if (step === 'make') make(dir);
else if (step === 'check') check(dir, file);
else if (step === 'fields') fields(dir);
else {
  console.error('usage: oracle.mjs make|fields|check [DIR]');
  process.exit(2);
}
