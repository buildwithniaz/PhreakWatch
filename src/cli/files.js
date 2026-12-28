// Reading captures from disk or from a pipe, and writing files.

import { closeSync, createReadStream, openSync, readSync, statSync, writeFileSync } from 'node:fs';
import { stderr, stdin, stdout } from 'node:process';
import { createGunzip, gzipSync } from 'node:zlib';
import { CaptureError, CaptureReader } from '../capture/capture.js';

/** A mistake the user can fix. It is shown without a stack trace. */
export class UserError extends Error {}

export const say = (text = '') => stdout.write(`${text}\n`);
export const warn = (text) => stderr.write(`${text}\n`);

function open(name) {
  if (name === '-') return stdin;
  try {
    const about = statSync(name);
    if (about.isDirectory()) throw new UserError(`${name} is a folder. Give me a capture file.`);
    if (!about.isFile()) return createReadStream(name); // a pipe can be read only once
    // Look at the first two bytes: the name does not always say that a file is compressed.
    const file = openSync(name, 'r');
    const start = Buffer.alloc(2);
    readSync(file, start, 0, 2, 0);
    closeSync(file);
    const stream = createReadStream(name, { highWaterMark: 1 << 18 });
    return start[0] === 0x1f && start[1] === 0x8b ? stream.pipe(createGunzip()) : stream;
  } catch (error) {
    throw error instanceof UserError ? error : new UserError(`I cannot read ${name}: ${reason(error)}`);
  }
}

/** All packets of a capture, in groups. `name` may be "-" for standard input. */
export async function* packetGroups(name) {
  const reader = new CaptureReader();
  try {
    for await (const chunk of open(name)) yield reader.push(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    if (reader.end()) warn('The last packet of this capture is incomplete. Everything before it was checked.');
  } catch (error) {
    if (error instanceof CaptureError) throw new UserError(`${name === '-' ? 'Standard input' : name}: ${error.message}`);
    if (error.code) throw new UserError(`I cannot read ${name}: ${reason(error)}`);
    throw error;
  }
}

/** Writes text or bytes. A name that ends in .gz is compressed. */
export function save(name, content) {
  try {
    writeFileSync(name, name.endsWith('.gz') ? gzipSync(content, { level: 9 }) : content);
  } catch (error) {
    throw new UserError(`I cannot write ${name}: ${reason(error)}`);
  }
}

const REASONS = {
  ENOENT: 'it does not exist.', EACCES: 'no permission.', EPERM: 'no permission.', EISDIR: 'it is a folder.',
  Z_DATA_ERROR: 'the compressed data is damaged.', Z_BUF_ERROR: 'the compressed file is not complete.',
};
export const reason = (error) => REASONS[error.code] ?? error.message;

/** A line on the screen that shows how far we are. Silent when nobody is looking. */
export function progress(title) {
  if (!stderr.isTTY) return () => {};
  let next = 0;
  return (packets) => {
    if (packets === undefined) stderr.write('\r\x1b[K');
    else if (performance.now() > next) {
      next = performance.now() + 100;
      stderr.write(`\r${title}: ${packets.toLocaleString('en')} packets \x1b[K`);
    }
  };
}
