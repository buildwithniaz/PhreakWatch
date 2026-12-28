// Reports: nothing from a packet may become code, control a terminal, or show what should be hidden.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { htmlReport } from '../src/report/html.js';
import { incidentText, wrap } from '../src/report/text.js';
import { bySeverity, clean, headline, phoneNumber, remarks, viewOf } from '../src/report/view.js';
import { playDay } from './helpers/play.js';

const { engine } = playDay({ seed: 31, customers: 80, hours: 18 });
const incidents = [...engine.incidents.all].sort(bySeverity);
const views = incidents.map((incident) => viewOf(incident));

test('every kind of incident can be shown as text and as HTML', () => {
  assert.ok(views.length > 15);
  for (const view of views) {
    const text = incidentText(view, { width: 80 });
    assert.ok(!/undefined|NaN|\[object|null/.test(text), text);
    // Only a single long word may be wider than the page.
    for (const line of text.split('\n')) assert.ok(line.length <= 80 || line.trim().split(' ').length < 4, line);
  }
  const html = htmlReport(views, { source: 'day.pcapng', summary: headline(incidents, { messages: 10, first: 0, last: 60 }), network: 'Home network: Shapla Mobile.' });
  assert.ok(!/undefined|NaN|\[object|<script|javascript:| on\w+=/i.test(html));
  assert.equal(html.match(/<article/g).length, views.length);
});

test('hostile names stay text', () => {
  const evil = { ...views[0], title: '<img src=x onerror=alert(1)>', customer: '"><script>', attackers: [{ address: '</article><b>', network: '&amp;', country: 'BD', messages: 1 }] };
  const html = htmlReport([evil], { source: '<script>.pcap', summary: 's', network: 'n' });
  assert.ok(!/<img|<script|<\/article><b>/.test(html));
  assert.equal(clean('a\u001b[31mb\u202ec\n'), 'a·[31mb·c·');
});

test('small helpers', () => {
  assert.equal(phoneNumber('8801061101203'), '+880 1061 101203');
  assert.equal(phoneNumber('447700900123'), '+447700900123');
  assert.equal(phoneNumber(''), '');
  assert.equal(wrap('one two three', 9, '- '), '- one two\n  three');
  assert.equal(headline([], { messages: 1234, first: 0, last: 7200 }), 'Nothing suspicious in 1,234 messages from 2 hours of traffic.');
  assert.equal(remarks({ missing: 0, messages: 100, fromOutside: 40 }), '');
  assert.equal(remarks({ missing: undefined, messages: 1, fromOutside: 1 }), '');
  assert.match(remarks({ missing: 1, messages: 99, fromOutside: 9 }), /^1 signalling packet is missing from this capture \(1\.0%\)[^.]*\.[^.]*\.$/);
  assert.match(remarks({ missing: 0, messages: 50, fromOutside: 50 }), /only what comes in/);
  assert.match(remarks({ missing: 0, messages: 50, fromOutside: 0 }), /both directions/);
});
