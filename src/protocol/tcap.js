// TCAP (ITU-T Q.773): questions and answers. A "begin" opens a conversation, each side gives it
// a number, and the "end" closes it. PhreakWatch pairs them to learn whether an attack worked.

import { DecodeError, bytes, concat, fromHex, readDigits, toHex, writeDigits } from '../lib/bytes.js';
import {
  application, context, readAll, readElement, readInteger, readOid, universal, writeElement, writeInteger, writeOid,
} from '../lib/ber.js';
import { branch } from '../lib/tree.js';
import { contextName } from './map.js';

const TYPE = {
  [application(1)]: 'unidirectional', [application(2)]: 'begin', [application(4)]: 'end', [application(5)]: 'continue',
  [application(7)]: 'abort',
};
const PART = {
  [context(1)]: 'invoke', [context(2)]: 'result', [context(3)]: 'error', [context(4)]: 'reject', [context(7)]: 'result',
};
const OTID = application(8);
const DTID = application(9);
const P_ABORT = application(10);
const DIALOGUE = application(11);
const COMPONENTS = application(12);
const EXTERNAL = universal(8);
const SEQUENCE = universal(16);
const INTEGER = universal(2);
const OID = universal(6);

const DIALOGUE_AS = '0.0.17.773.1.1.1';
const MAP_DIALOGUE_AS = '0.4.0.0.1.1.1.1';

/**
 * Returns { type, otid, dtid, context, target, parts }.
 * `context` is the application context (which service is wanted) and `target` is the IMSI that
 * MAP puts in the dialogue for services such as USSD and call forwarding.
 * Each part is { kind, id, code, global, param } with `param` still encoded.
 */
export function readTcap(b, start, end, cx) {
  const { notes, tree } = cx;
  const top = readElement(b, start, end, notes);
  const type = TYPE[top.key];
  if (!type) throw new DecodeError('not a TCAP message', start);
  if (top.next < end) notes.push({ code: 'extra-bytes', at: top.next, size: end - top.next });
  const out = { type, otid: '', dtid: '', context: '', target: '', parts: [] };
  const kids = branch(tree, 'TCAP', top.at, top.next, type);

  for (const el of readAll(b, top.body, top.end, notes)) {
    if (el.key === OTID) {
      out.otid = toHex(b.subarray(el.body, el.end));
      branch(kids, 'Sender transaction', el.at, el.next, out.otid);
    } else if (el.key === DTID) {
      out.dtid = toHex(b.subarray(el.body, el.end));
      branch(kids, 'Receiver transaction', el.at, el.next, out.dtid);
    } else if (el.key === P_ABORT) {
      out.reason = readInteger(b, el.body, el.end);
      branch(kids, 'Abort reason', el.at, el.next, out.reason);
    } else if (el.key === DIALOGUE) {
      readDialogue(b, el, out, notes, branch(kids, 'Dialogue', el.at, el.next));
    } else if (el.key === COMPONENTS) {
      for (const c of readAll(b, el.body, el.end, notes)) out.parts.push(readPart(b, c, notes));
    }
  }
  return out;
}

function readDialogue(b, el, out, notes, tree) {
  const external = readElement(b, el.body, el.end, notes);
  if (external.key !== EXTERNAL) return;
  const wrapped = readAll(b, external.body, external.end, notes).find((e) => e.key === context(0));
  if (!wrapped) return;
  const pdu = readElement(b, wrapped.body, wrapped.end, notes);
  for (const e of readAll(b, pdu.body, pdu.end, notes)) {
    if (e.key === context(1) && e.constructed) {
      const oid = readElement(b, e.body, e.end, notes);
      if (oid.key !== OID) continue;
      out.context = readOid(b, oid.body, oid.end);
      branch(tree, 'Service', oid.at, oid.next, contextName(out.context));
    } else if (e.key === context(30)) {
      readOpenInfo(b, e, out, notes, tree);
    }
  }
}

/** MAP-OpenInfo: [0] destination reference (the subscriber), [1] origination reference. */
function readOpenInfo(b, info, out, notes, tree) {
  const external = readElement(b, info.body, info.end, notes);
  const items = readAll(b, external.body, external.end, notes);
  const oid = items.find((e) => e.key === OID);
  const wrapped = items.find((e) => e.key === context(0));
  if (!oid || !wrapped || readOid(b, oid.body, oid.end) !== MAP_DIALOGUE_AS) return;
  const open = readElement(b, wrapped.body, wrapped.end, notes);
  if (open.key !== context(0) || !open.constructed) return;
  for (const e of readAll(b, open.body, open.end, notes)) {
    if (e.key !== context(0) || e.end - e.body < 2) continue;
    // An address that uses the "land mobile" plan (E.212) holds an IMSI, the others a number.
    const digits = readDigits(b, e.body + 1, e.end);
    if ((b[e.body] & 15) === 6 || /^\d{14,15}$/.test(digits)) out.target = digits;
    branch(tree, 'About subscriber', e.at, e.next, digits);
  }
}

function readPart(b, c, notes) {
  const out = { kind: PART[c.key] ?? 'unknown', id: undefined, code: undefined, global: false, param: undefined, at: c.at, end: c.next };
  if (out.kind === 'unknown') return out;
  let items = readAll(b, c.body, c.end, notes);
  if (items[0]?.key === INTEGER) {
    const id = items.shift();
    out.id = readInteger(b, id.body, id.end);
  }
  if (out.kind === 'reject') return out;
  if (out.kind === 'invoke' && items[0]?.key === context(0) && !items[0].constructed) items.shift(); // linked id
  if (out.kind === 'result' && items[0]?.key === SEQUENCE) items = readAll(b, items[0].body, items[0].end, notes);
  const code = items[0];
  if (code?.key === INTEGER || code?.key === OID) {
    items.shift();
    out.codeAt = [code.at, code.next];
    out.global = code.key === OID;
    out.code = out.global ? readOid(b, code.body, code.end) : readInteger(b, code.body, code.end);
  }
  out.param = items[0];
  return out;
}

// ---- writing ---------------------------------------------------------------------------

/** Simulator only. part: { kind, id, code, param } with `param` already encoded. */
export function writePart({ kind, id = 1, code, param = bytes(), global = false }) {
  const invokeId = writeElement(INTEGER, false, writeInteger(id));
  if (kind === 'reject') return writeElement(context(4), true, concat(invokeId, writeElement(context(1), false, bytes(0))));
  const codeEl = code === undefined ? bytes()
    : global ? writeElement(OID, false, writeOid(code)) : writeElement(INTEGER, false, writeInteger(code));
  if (kind === 'invoke') return writeElement(context(1), true, concat(invokeId, codeEl, param));
  if (kind === 'error') return writeElement(context(3), true, concat(invokeId, codeEl, param));
  const body = param.length || code !== undefined ? writeElement(SEQUENCE, true, concat(codeEl, param)) : bytes();
  return writeElement(context(2), true, concat(invokeId, body));
}

const TAG = { begin: 2, end: 4, continue: 5, abort: 7 };

/** `parts` are finished components, `accept` turns the dialogue into the answering form. */
export function writeTcap({ type, otid, dtid, context: oid, target, accept = false }, parts = []) {
  const body = [];
  if (otid) body.push(writeElement(OTID, false, fromHex(otid)));
  if (dtid) body.push(writeElement(DTID, false, fromHex(dtid)));
  if (oid) body.push(writeDialogue(oid, target, accept));
  if (parts.length) body.push(writeElement(COMPONENTS, true, concat(...parts)));
  if (type === 'abort') body.push(writeElement(P_ABORT, false, bytes(0)));
  return writeElement(application(TAG[type]), true, concat(...body));
}

function writeDialogue(oid, target, accept) {
  const version = writeElement(context(0), false, bytes(7, 0x80));
  const name = writeElement(context(1), true, writeElement(OID, false, writeOid(oid)));
  const tail = [];
  if (accept) {
    tail.push(
      writeElement(context(2), true, writeElement(INTEGER, false, bytes(0))),
      writeElement(context(3), true, writeElement(context(1), true, writeElement(INTEGER, false, bytes(0)))),
    );
  } else if (target) {
    const open = writeElement(context(0), true, writeElement(context(0), false, concat(bytes(0x96), writeDigits(target))));
    const external = writeElement(EXTERNAL, true, concat(
      writeElement(OID, false, writeOid(MAP_DIALOGUE_AS)), writeElement(context(0), true, open),
    ));
    tail.push(writeElement(context(30), true, external));
  }
  const pdu = writeElement(application(accept ? 1 : 0), true, concat(version, name, ...tail));
  return writeElement(DIALOGUE, true, writeElement(EXTERNAL, true, concat(
    writeElement(OID, false, writeOid(DIALOGUE_AS)), writeElement(context(0), true, pdu),
  )));
}
