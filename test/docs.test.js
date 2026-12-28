// Documentation goes out of date in silence. These tests make some noise.

import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import { RULES } from '../src/detect/rules.js';
import { ATTACKS } from '../src/sim/attacks.js';
import { detections } from '../tools/build-docs.mjs';
import { playDay } from './helpers/play.js';

const root = new URL('../', import.meta.url);
const read = (path) => readFileSync(new URL(path, root), 'utf8').replaceAll('\r\n', '\n');

test('docs/DETECTIONS.md is made from the current rules', () => {
  assert.equal(read('docs/DETECTIONS.md'), detections(), 'run: node tools/build-docs.mjs');
});

test('docs/ATTACKS.md describes every attack and names the rules that catch it', () => {
  const sections = new Map([...read('docs/ATTACKS.md').matchAll(/^### (.+) \(`(.+)`\)\n([^]*?)(?=\n##|$(?![^]))/gm)].map(([, title, id, text]) => [id, { title, text }]));
  assert.deepEqual([...sections.keys()].sort(), Object.keys(ATTACKS).sort());
  const day = playDay({ seed: 21 });
  for (const [id, { title, text }] of sections) {
    assert.equal(title, ATTACKS[id].title);
    const named = (/Caught by: (.+)\./.exec(text)?.[1] ?? '').split(', ');
    for (const rule of named) assert.ok(RULES[rule], `${id}: ${rule}`);
    const raised = new Set(day.alarms.filter((alarm) => day.labels.get(alarm.n)?.attack === id).map((alarm) => alarm.rule));
    assert.ok(raised.size, id);
    for (const rule of raised) assert.ok(named.includes(rule), `${id} also raises ${rule}`);
  }
});

test('links between the documents lead somewhere', () => {
  const pages = ['README.md', ...readdirSync(new URL('docs/', root)).filter((name) => name.endsWith('.md')).map((name) => `docs/${name}`)];
  const anchors = (page) => new Set([...read(page).matchAll(/^#+ (.+)$/gm)].map(([, title]) => title.toLowerCase().replace(/[^\p{L}\p{N} _-]/gu, '').replaceAll(' ', '-')));
  for (const page of pages) {
    for (const [, target] of read(page).matchAll(/\]\((?!https?:|mailto:)([^)\s]+)\)/g)) {
      const { pathname, hash } = new URL(target, new URL(page, root));
      const path = decodeURIComponent(pathname);
      assert.ok(existsSync(new URL(`file://${pathname}`)), `${page} links to ${target}`);
      if (hash && path.endsWith('.md')) assert.ok(anchors(new URL(`file://${pathname}`)).has(hash.slice(1)), `${page} links to ${target}`);
    }
  }
});

test('README.md names the attacks, rules and commands that exist', () => {
  const text = read('README.md');
  assert.match(text, new RegExp(`\\b${Object.keys(ATTACKS).length} attacks\\b`));
  assert.match(text, new RegExp(`\\b${Object.keys(RULES).length} rules\\b`));
  for (const [rule] of text.matchAll(/PW-\d{3}/g)) assert.ok(RULES[rule], rule);
});
