// The rule book. Reports, the website and docs/DETECTIONS.md are all made from this list.
//
// The first three groups follow the filter categories of the GSMA (documents FS.11 for SS7 and
// FS.19 for Diameter). `technique` is the matching entry in MoTIF, the GSMA's list of attack
// techniques for mobile networks.

export const GROUPS = {
  1: 'Never valid from outside',
  2: 'Only for the home network of the customer',
  3: 'Only for the network the customer is visiting',
  4: 'Text messages',
  5: 'Disguise',
  6: 'Patterns over time',
};

export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const worse = (a, b) => (SEVERITIES.indexOf(a) >= SEVERITIES.indexOf(b) ? a : b);

const rule = (id, severity, technique, title, what, why, advice) => ({ id, severity, technique, title, what, why, advice });

const LIST = [
  rule('PW-101', 'high', 'MOT5012.501', 'Location asked at the register',
    'Another network asked our customer register directly where a phone is.',
    'This question exists for use inside one network. One answer gives away the cell the phone is in.',
    'Block operations 71, 83 and 85 from other networks at the border.'),
  rule('PW-102', 'high', 'MOT5019.302', 'Identity or route asked at the register',
    'Another network asked our register for the secret identity of a customer, or how to route a call to them.',
    'With the identity (IMSI) and the serving switch, an attacker has everything needed for the next step.',
    'Block operations 22, 24, 58 and 62 from other networks. Calls from abroad arrive at your gateway switch, so nobody outside needs them.'),
  rule('PW-103', 'high', 'MOT3003.301', 'Internal operation from outside',
    'Another network used an operation that has no meaning between networks.',
    'Such operations change or read internal data. Real partners never send them.',
    'Block every operation on the "never valid from outside" list at the border.'),

  rule('PW-201', 'high', 'MOT5012.501', 'Phone located by the wrong network',
    'A network that is not the home of the customer asked a switch where the phone is.',
    'Only the home network may ask this. It is the most common way to follow somebody around the world.',
    'At the border, compare the sender with the home network in the IMSI. For your own customers, block it always.'),
  rule('PW-202', 'high', 'MOT1565.001', 'Customer profile changed by the wrong network',
    'A network that is not the home of the customer tried to change the service profile in a switch.',
    'A changed profile can send every call through the attacker first, or take services away.',
    'Block operations 7 and 8 for your own customers from outside. Restore the profile from your register.'),
  rule('PW-203', 'high', 'MOT1565.001', 'Customer cut off by the wrong network',
    'A network that is not the home of the customer told a switch that the customer has left.',
    'The phone cannot be reached until it registers again. Attackers also do this before a takeover.',
    'Block operation 3 for your own customers from outside. Ask the phone to register again.'),
  rule('PW-204', 'high', 'MOT3003.301', 'Home-only request from the wrong network',
    'A network that is not the home of the customer used an operation that only the home network may use.',
    'It can show fake menus on the phone, start a trace or make switches drop their customer data.',
    'Compare the sender with the home network in the IMSI and block what does not match.'),

  rule('PW-301', 'critical', 'MOT1557', 'Impossible journey',
    'A network abroad says that the phone just arrived there, but nobody can travel that fast.',
    'Whoever holds the registration receives the calls and texts of the customer, bank codes included.',
    'Reject the registration and page the phone at its last known switch. Warn banks before they send codes.'),
  rule('PW-302', 'critical', 'MOT1199.301', 'Registration without an agreement',
    'A network without a roaming agreement tried to register a customer or asked for their keys.',
    'Without an agreement no customer can be there, so there is no harmless explanation.',
    'Refuse registrations and key requests from all networks you have no agreement with.'),
  rule('PW-303', 'high', 'MOT1557', 'Suspicious registration',
    'A registration abroad that is possible, but several things about it do not add up.',
    'Careful attackers pick a nearby country, so that the travel time looks right.',
    'Page the phone at its last known switch before you accept. If it answers there, the registration is false.'),
  rule('PW-304', 'medium', 'MOT3004.301', 'Radio keys collected',
    'A network asked for the keys of a customer who never arrived there.',
    'Fresh keys let a fake mast look real to the phone, and help to listen to its calls.',
    'Limit key requests to networks where the customer registers. Treat unused keys as stolen.'),
  rule('PW-305', 'high', 'MOT1036', 'Customer action from the wrong place',
    'A network sent something in the name of a customer who is not there.',
    'This is how attackers dial wallet codes, forward calls or send texts as somebody else.',
    'Accept such requests only from the network where the customer is registered right now.'),

  rule('PW-401', 'high', 'MOT5019.302', 'Phone numbers looked up in bulk',
    'One sender asked for the route to many numbers and never sent the texts that should follow.',
    'This is how lists of active customers and their identities are made.',
    'Turn on SMS home routing, which answers with a stand-in identity. Block the sender.'),
  rule('PW-402', 'high', 'MOT1036', 'Text injected from outside',
    'A text was sent straight to a phone by somebody who never asked where the phone is.',
    'It passes by every spam filter and can show any sender name, for example a bank.',
    'Turn on SMS home routing and accept incoming texts only through it.'),
  rule('PW-403', 'high', 'MOT5019.301', 'Silent text',
    'A text that the phone confirms but never shows to its owner.',
    'It proves that the phone is on and makes it send a radio signal that can be tracked.',
    'Drop texts with protocol id 64, or with a coding from 192 to 199, unless they come from the home network.'),
  rule('PW-404', 'critical', 'MOT3003.301', 'Hidden command for the SIM card',
    'A text from outside that is handed to the SIM card instead of the person.',
    'Old SIM card software can be told to report its location or open a web page this way (Simjacker).',
    'Drop SIM card texts that do not come from the home network. Update old SIM card software.'),

  rule('PW-501', 'critical', 'MOT1036.301', 'Our own address used from outside',
    'A message arrived from another network but shows one of our own machines as sender.',
    'The sender address is forged, so that our network trusts the message.',
    'Drop messages from outside that carry your own addresses. No roaming partner needs them.'),
  rule('PW-502', 'critical', 'MOT3005.301', 'Field written so that filters miss it',
    'A field, or the type of a text, was written in an odd way that normal equipment never uses.',
    'Many firewalls do not recognise the odd form and let the message pass unchecked.',
    'Block it. Test whether your firewall and your switches read odd tags the same way.'),
  rule('PW-503', 'high', 'MOT3005', 'Several questions in one message',
    'One message held several different operations.',
    'A simple filter checks only the first one. The second one does the damage.',
    'Check every operation in a message, not only the first.'),
  rule('PW-504', 'high', 'MOT3005', 'Operation in the wrong place',
    'The operation does not belong to the service that was opened, or its number was written in an unusual form.',
    'Lists of blocked operations can be avoided this way, while some equipment still understands it.',
    'Allow only the combinations of service and operation that the standard describes.'),
  rule('PW-505', 'medium', 'MOT3005', 'Message that cannot be read properly',
    'A message was broken, or something was missing that must be there.',
    'It may be a fault, but attackers also send broken messages to find out what gets through.',
    'Block messages whose customer identity cannot be read. Tell the partner if it keeps happening.'),

  rule('PW-601', 'medium', 'MOT1046.301', 'Address scan',
    'One sender knocked on many of our addresses that do not exist.',
    'Attackers do this to find out which machines there are.',
    'Block the sender and answer nothing for addresses that are not in use.'),
  rule('PW-602', 'critical', 'MOT3005', 'One customer attacked from several networks',
    'The same customer was attacked from several addresses that seem unrelated.',
    'Tracking companies rent addresses in many countries and switch between them to stay unnoticed.',
    'Protect this customer first. Look for the same pattern of addresses against others.'),
];

export const RULES = Object.fromEntries(LIST.map((r) => [r.id, { ...r, group: GROUPS[r.id[3]] }]));

// ---- what each operation is ------------------------------------------------------------

/**
 * Operations by short name, sorted by who may use them between networks:
 *   nobody       ask (location), identify (identity or route), internal (anything else)
 *   home only    locate, profile, detach, push
 *   visited only register, keys, act, leave
 *   anybody      lookup and text (needed to deliver texts), report
 */
const BY_USE = {
  ask: ['ATI', 'PSL', 'SRILCS', 'PLR', 'RIR', 'LRR'],
  identify: ['SRI', 'SRIGPRS', 'SIMSI', 'ATSI', 'UDR', 'UAR', 'SAR', 'MAR'],
  locate: ['PSI'],
  profile: ['ISD', 'DSD', 'IDR', 'DSR'],
  detach: ['CL', 'CLR'],
  push: ['PRN', 'USSR', 'USSN', 'ATRACE', 'RESET', 'RSR'],
  register: ['UL', 'UGL', 'ULR'],
  keys: ['SAI', 'AIR'],
  act: ['REGSS', 'ERASS', 'ACTSS', 'DEASS', 'INTSS', 'USSD', 'MOFSM', 'RSM', 'NSP', 'RD', 'AFR', 'NOR', 'OFR', 'registerPassword', 'getPassword', 'processUnstructuredSS-Data', 'beginSubscriberActivity', 'noteMM-Event', 'ss-InvocationNotification'],
  leave: ['PMS', 'PUR'],
  lookup: ['SRISM', 'SRR'],
  text: ['MTFSM', 'TFR'],
  report: ['RSDS', 'RDR', 'ASC', 'ALR', 'alertServiceCentreWithoutResult', 'informServiceCentre'],
};
const USE = new Map(Object.entries(BY_USE).flatMap(([use, names]) => names.map((name) => [name, use])));

/** What a decoded part is used for. Everything not named above should stay inside one network. */
export function useOf(part) {
  if (part.short === 'MOFSM' && part.towardsPhone) return 'text'; // old networks use one operation for both ways
  // The 4G profile message doubles as a location question when these flags are set.
  if (part.short === 'IDR' && (part.data['IDR-Flags'] ?? 0) & 0x18) return 'locate';
  return USE.get(part.short) ?? 'internal';
}
