// What a message does, in words that need no manual.

/** What is odd about the way a message is written. The notes come from the decoders. */
const ODD = {
  'long-tag': (n) => `At byte ${n.at}, a field is marked with the long tag ${n.wire}${n.usual ? `, where ${n.usual} is enough` : ''}.`,
  'long-length': (n) => `At byte ${n.at}, a length is written in a longer form than it needs.`,
  misplaced: (n) => `The field "${n.field}" comes twice or in the wrong place, so two readers may see different things.`,
  repeated: (n) => `These fields come more than once: ${n.field}.`,
  reserved: () => 'The text has the reserved type 3. Phones treat it like any other text, but a filter may skip it.',
  missing: (n) => `The field "${n.field}" must be there, but it is missing.`,
  unreadable: (n) => `Part of it cannot be read: ${n.field}.`,
  'extra-bytes': () => 'There are bytes left over at the end.',
};
export const oddity = (note) => ODD[note.code]?.(note) ?? `Something is odd: ${note.code}.`;

const code = (text = '') => {
  const start = /^[*#]*\d+/.exec(text)?.[0];
  return start ? `${start}${text.length > start.length + 1 ? '…' : ''}#` : 'a service code';
};

/** Keyed by the short name of the operation. */
const SAY = {
  ATI: () => 'Asked the register where the phone is',
  PSL: () => 'Asked for the exact position of the phone',
  PLR: () => 'Asked for the exact position of the phone',
  SRILCS: () => 'Asked which switch can locate the phone',
  RIR: () => 'Asked which switch can locate the phone',
  SRI: () => 'Asked how to route a call to the customer',
  SRIGPRS: () => 'Asked for the data address of the phone',
  SIMSI: () => 'Asked for the identity (IMSI) of the customer',
  ATSI: () => 'Asked for the service profile of the customer',
  ATM: () => 'Tried to change the customer record',
  UDR: () => 'Asked for the customer record',
  PSI: () => 'Asked the switch where the phone is',
  ISD: (d) => {
    const control = d.camel?.callTriggers?.triggers?.[0]?.controlPoint;
    return control ? `Told the switch to ask ${control} before every call` : 'Changed the service profile in the switch';
  },
  IDR: (d) => ((d['IDR-Flags'] ?? 0) & 0x18 ? 'Asked the 4G switch where the phone is' : 'Changed the service profile in the 4G switch'),
  DSD: () => 'Took services away from the customer',
  DSR: () => 'Took 4G services away from the customer',
  CL: () => 'Told the switch that the customer has left',
  CLR: () => 'Told the 4G switch that the customer has left',
  PRN: () => 'Asked for a number to route a call to the phone',
  USSR: () => 'Opened a menu on the phone',
  USSN: () => 'Showed a message on the phone',
  ATRACE: () => 'Started a trace of the customer',
  RESET: () => 'Said that a register has restarted',
  RSR: () => 'Said that a register has restarted',
  UL: (d) => `Registered the phone at ${d.vlrNumber ?? 'its own switch'}`,
  UGL: (d) => `Registered the phone for data at ${d.sgsnNumber ?? 'its own switch'}`,
  ULR: () => 'Registered the phone for 4G',
  SAI: () => 'Asked for radio keys',
  AIR: () => 'Asked for 4G radio keys',
  USSD: (d) => `Dialled ${code(d.text)} as the customer`,
  REGSS: (d) => `Forwarded the customer's calls${d.forwardedTo ? ` to ${d.forwardedTo}` : ''}`,
  ERASS: () => 'Removed a call service of the customer',
  ACTSS: () => 'Switched on a call service of the customer',
  DEASS: () => 'Switched off a call service of the customer',
  INTSS: () => 'Read the call services of the customer',
  MOFSM: () => 'Sent a text as the customer',
  RSM: () => 'Said that the phone is reachable again',
  NSP: () => 'Said that the phone is reachable again',
  RD: () => 'Asked for the customer profile',
  NOR: () => 'Sent news about the phone',
  PMS: () => 'Said that the phone has been off for a long time',
  PUR: () => 'Said that the phone has been off 4G for a long time',
  SRISM: () => 'Asked which switch serves the customer',
  SRR: () => 'Asked which 4G switch serves the customer',
  MTFSM: (d, part) => sentText(part),
  TFR: (d, part) => sentText(part),
};

function sentText({ sms }) {
  if (sms?.forSim) return 'Sent a hidden text to the SIM card';
  if (sms?.silent) return 'Sent a silent text to the phone';
  return `Sent a text to the phone${sms?.party ? ` that shows "${sms.party}" as sender` : ''}`;
}

export function describe({ part }) {
  if (part.short === 'MOFSM' && part.towardsPhone) return sentText(part);
  return SAY[part.short]?.(part.data, part) ?? `Used the operation ${part.name || part.code}`;
}

/** Where an answer says the phone is, or undefined. */
function place(data) {
  const info = data.subscriberInfo;
  const location = info?.location ?? info?.locationData;
  const cell = location?.cell?.id ?? location?.cell?.area
    ?? data['EPS-Location-Information']?.['MME-Location-Information']?.['E-UTRAN-Cell-Global-Identity'];
  const position = data.position ?? location?.position;
  if (cell) return `cell ${cell}`;
  if (position) return `${position.lat}, ${position.lon}`;
  return location?.vlrNumber ? `switch ${location.vlrNumber}` : undefined;
}

/** What a successful question gave the attacker: [kind, sentence], or undefined for nothing. */
export function lossFrom(ask, data) {
  const { use, part } = ask;
  const where = place(data);
  if (where) return ['location', `The location was given away: ${where}.`];
  if (use === 'identify') return data.imsi ? ['identity', 'The identity (IMSI) of the customer was given away.'] : undefined;
  if (use === 'keys') {
    const sets = data.sets?.quintets ?? data.sets?.triplets ?? data.triplets;
    const count = sets?.length ?? (data['Authentication-Info'] ? 1 : 0);
    return count ? ['keys', `${count} ${count === 1 ? 'set' : 'sets'} of radio keys ${count === 1 ? 'was' : 'were'} given away.`] : undefined;
  }
  if (use === 'register') return ['registration', 'Our register accepted the false registration.'];
  if (use === 'profile') {
    const control = part.data.camel?.callTriggers?.triggers?.[0]?.controlPoint;
    return control ? ['calls', `The switch now asks ${control} before every call.`] : ['service', 'The switch accepted the changed profile.'];
  }
  if (use === 'detach') return ['service', 'The switch removed the customer. No calls or texts arrive.'];
  if (use === 'leave') return ['service', 'Our register marked the phone as gone. No calls or texts arrive.'];
  if (part.short === 'REGSS') return ['forwarding', `Incoming calls now go to ${part.data.forwardedTo ?? 'another number'}.`];
  if (part.short === 'USSD') return ['money', `Our network carried out ${code(part.data.text)}.`];
  if (use === 'text') return ['injected', `The phone accepted the ${part.sms?.forSim ? 'hidden' : part.sms?.silent ? 'silent' : 'fake'} text.`];
  return undefined;
}
