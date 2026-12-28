// The command line as people use it: files, pipes, exit codes and mistakes.

import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { readCapture, writeCapture } from '../src/capture/capture.js';
import { serve } from '../src/cli/server.js';
import { RULES } from '../src/detect/rules.js';

const PROGRAM = fileURLToPath(new URL('../bin/phreakwatch.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'phreakwatch-'));
const at = (name) => join(dir, name);
after(() => rmSync(dir, { recursive: true, force: true }));

function run(...args) {
  return new Promise((done) => {
    execFile(process.execPath, [PROGRAM, ...args], { maxBuffer: 1 << 26 }, (error, stdout, stderr) => done({ code: error?.code ?? 0, stdout, stderr }));
  });
}

function pipe(data, ...args) {
  return new Promise((done) => {
    const child = spawn(process.execPath, [PROGRAM, ...args]);
    const out = { stdout: '', stderr: '' };
    for (const name of ['stdout', 'stderr']) child[name].setEncoding('utf8').on('data', (text) => { out[name] += text; });
    child.on('close', (code) => done({ code, ...out }));
    child.stdin.end(data);
  });
}

describe('command line', { concurrency: 6 }, () => {
  before(async () => {
    const [busy, quiet, profile] = await Promise.all([
      run('simulate', at('busy.pcapng.gz'), '--hours', '6', '--customers', '40', '--seed', '5', '--attacks', 'steal-code,find-phone,harvest', '--labels', at('busy.csv')),
      run('simulate', at('quiet.pcapng'), '--hours', '3', '--customers', '40', '--seed', '6', '--attacks', 'none'),
      run('profile'),
    ]);
    assert.deepEqual([busy.code, quiet.code, profile.code], [0, 0, 0], busy.stderr + quiet.stderr + profile.stderr);
    writeFileSync(at('profile.json'), profile.stdout);
  });

  test('help, version and the list of rules', async () => {
    const [help, version, rules, nothing] = await Promise.all([run('--help'), run('-v'), run('rules'), run()]);
    assert.match(help.stdout, /phreakwatch analyze <capture>/);
    assert.equal(nothing.stdout, help.stdout);
    assert.match(version.stdout, /^\d+\.\d+\.\d+\n$/);
    assert.equal(rules.stdout.trim().split('\n').length, Object.keys(RULES).length);
  });

  test('analyze finds the hidden attacks and says so in its exit code', async () => {
    const [guessed, known, calm] = await Promise.all([run('analyze', at('busy.pcapng.gz')), run('analyze', at('busy.pcapng.gz'), '--profile', at('profile.json')), run('analyze', at('quiet.pcapng'))]);
    for (const { code, stdout } of [guessed, known]) {
      assert.equal(code, 1);
      assert.match(stdout, /Text messages stolen/);
      assert.match(stdout, /Phone located/);
      assert.match(stdout, /Phone numbers looked up in bulk|Customer identity given away/);
      assert.match(stdout, /^3 incidents in /m);
    }
    assert.match(guessed.stdout, /Home network guessed from the traffic: the network in Bangladesh, addresses 88010/);
    assert.equal(calm.code, 0);
    assert.match(calm.stdout, /^Nothing suspicious in /m);
  });

  test('JSON lines, masking, HTML report and evidence', async () => {
    const busy = [at('busy.pcapng.gz'), '--profile', at('profile.json')];
    const [json, masked, files] = await Promise.all([
      run('analyze', ...busy, '--json'), run('analyze', ...busy, '--json', '--mask'), run('analyze', ...busy, '--html', at('report.html'), '--evidence', at('evidence.pcapng')),
    ]);
    const incidents = json.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(incidents.length, 3);
    for (const { first, severity, steps } of incidents) {
      assert.match(first, /^2026-12-\d\dT\d\d:\d\d:\d\d/);
      assert.ok(['medium', 'high', 'critical'].includes(severity) && steps.length);
    }
    const { imsi } = incidents.find((incident) => incident.imsi);
    assert.ok(!masked.stdout.includes(imsi) && masked.stdout.includes(imsi.slice(-2)));

    assert.match(readFileSync(at('report.html'), 'utf8'), /<h2>Text messages stolen<\/h2>/);
    const original = new Map(readCapture(new Uint8Array(gunzipSync(readFileSync(at('busy.pcapng.gz'))))).map((packet) => [packet.time, packet]));
    const evidence = readCapture(new Uint8Array(readFileSync(at('evidence.pcapng'))));
    assert.ok(evidence.length > 3);
    for (const packet of evidence) {
      assert.deepEqual(packet.data, original.get(packet.time).data);
      assert.match(packet.comment, /^Incident \d+: /);
    }
    assert.match(files.stderr, new RegExp(`${evidence.length} packets written`));
  });

  test('watch reads a live pipe', async () => {
    const data = gunzipSync(readFileSync(at('busy.pcapng.gz')));
    const [text, json] = await Promise.all([pipe(data, 'watch', '--profile', at('profile.json')), pipe(data, 'watch', '--profile', at('profile.json'), '--json')]);
    assert.equal(text.code, 1, text.stderr);
    assert.match(text.stdout, /news about #\d/);
    assert.match(text.stdout, /^3 incidents in /m);
    assert.ok(json.stdout.trim().split('\n').every((line) => JSON.parse(line).id));
  });

  test('explain shows a packet of a capture, or hex', async () => {
    const labels = readFileSync(at('busy.csv'), 'utf8').trim().split('\n');
    assert.equal(labels[0], 'packet,attack,run');
    const [number] = labels[1].split(',');
    const [packet] = readCapture(new Uint8Array(readFileSync(at('quiet.pcapng'))));
    const hex = Buffer.from(packet.data).toString('hex').replace(/../g, '$& ').trim();
    const [fromFile, fromHex, junk] = await Promise.all([run('explain', at('busy.pcapng.gz'), number), run('explain', hex), run('explain', 'ff ff ff')]);
    assert.match(fromFile.stdout, /SCCP[\s\S]*TCAP[\s\S]*MAP|Diameter/);
    assert.equal(fromHex.code, 0);
    assert.match(fromHex.stdout, /IPv4/);
    assert.equal(junk.code, 1);
  });

  test('a profile can be guessed and used again', async () => {
    const { stdout, stderr } = await run('profile', at('busy.pcapng.gz'));
    const profile = JSON.parse(stdout);
    assert.deepEqual([profile.country, profile.imsi], ['BD', ['47099']]);
    assert.match(stderr, /guessed from the traffic/);
  });

  test('mistakes are explained without a stack trace', async () => {
    writeFileSync(at('letter.txt'), 'Dear Sir or Madam, this is not a capture file.');
    writeFileSync(at('broken.json'), '{"name": ');
    writeFileSync(at('wrong.json'), '{"name": "x", "country": "Bangladesh"}');
    writeFileSync(at('empty.pcapng'), writeCapture([]));
    const cases = [
      [['analyse', 'x'], /I do not know "analyse"/], [['analyze'], /Which file/], [['analyze', at('nothing.pcap')], /does not exist/], [['analyze', dir], /is a folder/],
      [['analyze', at('letter.txt')], /not a pcap/], [['analyze', at('quiet.pcapng'), '--profile', at('broken.json')], /not valid JSON/],
      [['analyze', at('quiet.pcapng'), '--profile', at('wrong.json')], /country/], [['analyze', at('quiet.pcapng'), '--min', 'huge'], /--min must be/],
      [['analyze', at('quiet.pcapng'), '--mask', '--evidence', 'x'], /do not go together/], [['analyze', at('quiet.pcapng'), '--colour'], /--colour|Unknown option/],
      [['watch'], /know your network/], [['simulate'], /Where shall I write/], [['simulate', at('x'), '--attacks', 'magic'], /no attack "magic"/],
      [['simulate', at('x'), '--hours', 'two'], /--hours must be/], [['simulate', join(dir, 'no', 'such', 'x')], /cannot write/], [['explain'], /Give me hex/], [['explain', at('quiet.pcapng'), '999999'], /has no packet/],
      [['explain', 'hello'], /neither a file nor hex/], [['demo', '--port', 'x'], /--port must be/],
    ];
    const results = await Promise.all(cases.map(([args]) => run(...args)));
    results.forEach(({ code, stderr, stdout }, i) => {
      const [args, expected] = cases[i];
      assert.equal(code, 2, `${args.join(' ')}: ${stdout}${stderr}`);
      assert.match(stderr, expected);
      assert.ok(!/\n\s+at |should not happen/.test(stderr), stderr);
    });
    const { code, stdout } = await run('analyze', at('empty.pcapng'));
    assert.deepEqual([code, /nothing to check/.test(stdout)], [0, true]);
  });
});

test('the demo server shows the page and nothing else', async (t) => {
  const { url: address, stop } = await serve(0);
  t.after(stop);
  const get = async (path) => {
    const response = await fetch(new URL(path, address));
    return { status: response.status, type: response.headers.get('content-type'), text: await response.text() };
  };
  const page = await get('/');
  assert.equal(page.status, 200);
  assert.match(page.text, /<title>PhreakWatch/);
  assert.match((await get('/app/main.js')).type, /javascript/);
  assert.equal((await get('/samples/shapla-mobile.json')).status, 200);
  for (const path of ['/package.json', '/test/cli.test.js', '/app/..%2fpackage.json', '/app/%2e%2e/package.json', '/src/..%5cpackage.json', '/app/', '/.git/config', '/%', '/app/none.js']) {
    assert.equal((await get(path)).status, 404, path);
  }
  // Every file that the page needs is really there.
  const seen = new Set();
  const visit = async (path) => {
    if (seen.has(path)) return;
    seen.add(path);
    const { status, text } = await get(path);
    assert.equal(status, 200, path);
    if (path.endsWith('.js')) for (const [, next] of text.matchAll(/^(?:import|export)[^;]*?from '([^']+)'/gm)) await visit(new URL(next, new URL(path, address)).pathname);
  };
  for (const [, path] of page.text.matchAll(/(?:src|href)="((?:app|samples)\/[^"]+)"/g)) await visit(`/${path}`);
  assert.ok(seen.size > 25, `${seen.size}`);
});
