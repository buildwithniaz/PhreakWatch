// Exactly what visitors of the website see: each attack on the same customer, first while PhreakWatch
// only watches, then while it protects the network.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ATTACKS, Lab } from '../app/lab.js';
import { viewOf } from '../src/report/view.js';

const ALL = Object.keys(ATTACKS);

function play(protect) {
  const lab = new Lab();
  lab.net.run(lab.ready);
  const quiet = lab.engine.stats.alerts;
  lab.protect = protect;
  const results = ALL.map((id) => {
    lab.start(id);
    const fresh = { ...lab.believed, money: lab.victim.customer.money };
    const events = [];
    for (let batch = lab.next(); batch; batch = lab.next()) events.push(...batch);
    const { incident } = lab;
    return { id, events, fresh, incident, view: incident && viewOf(incident), believed: lab.believed, stolen: events.filter((e) => e.kind === 'steal').map((e) => e.what) };
  });
  return { lab, quiet, results };
}

const watching = play(false);
const protecting = play(true);

test('half a day of ordinary life raises no alert before the page opens', () => {
  assert.deepEqual([watching.quiet, protecting.quiet], [0, 0]);
});

test('every attack starts from a healthy phone', () => {
  for (const { id, fresh } of [...watching.results, ...protecting.results]) assert.deepEqual([fresh.right, fresh.money], [true, 8500], id);
});

test('watching: every attack reaches its goal and becomes a story, and most of them do damage', () => {
  for (const { id, incident, view, events, stolen } of watching.results) {
    assert.ok(incident, id);
    assert.ok(stolen.includes(ATTACKS[id].goal), `${id} got ${stolen}`);
    // The line after the loot tells what it is, and the page marks it.
    assert.ok(events.every((event, i) => event.kind !== 'steal' || events.slice(i).some((later) => later.kind === 'say')), id);
    assert.equal(incident.stopped, false, id);
    assert.ok(view.reasons.length && view.advice.length && view.steps.some((step) => step.kind === 'attack'), id);
    assert.ok(events.some((event) => event.kind === 'message' && event.attack), id);
  }
  assert.ok(watching.results.filter(({ view }) => view.losses.length).length >= 18);
});

test('watching: the stolen code, the empty wallet and the false address are visible', () => {
  const of = (id) => watching.results.find((result) => result.id === id);
  assert.ok(of('steal-code').stolen.includes('text'));
  assert.ok(of('empty-wallet').events.some((event) => event.kind === 'money' && event.left < 8500));
  const places = of('steal-code').events.filter((event) => event.kind === 'say').map((event) => event.text).join(' ');
  assert.match(places, /login code/);
});

test('protecting: nobody reaches the goal, except for the first few answers to a bulk lookup or a scan', () => {
  for (const { id, incident, stolen, believed, events } of protecting.results) {
    assert.ok(incident?.stopped, id);
    assert.ok(!stolen.includes(ATTACKS[id].goal) || ['harvest', 'scan'].includes(id), `${id} got ${stolen}`);
    assert.equal(events.some((event) => event.kind === 'money'), false, id);
    assert.equal(believed.right, true, `${id}: the network knows where the phone is`);
  }
});

test('the page gets every message with its packet and its two ends', () => {
  for (const { id, events } of watching.results) {
    for (const event of events.filter((e) => e.kind === 'message')) {
      assert.ok(event.packet.data.length > 40 && event.from && Number.isInteger(event.packet.n), id);
    }
  }
});
