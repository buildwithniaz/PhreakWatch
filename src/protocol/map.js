// MAP (3GPP TS 29.002): the language phone networks use to find, reach and serve a customer.
// Every operation that matters for security is described here once, as a schema.

import { DecodeError, concat } from '../lib/bytes.js';
import { branch, findBranch } from '../lib/tree.js';
import {
  ADDRESS, BITS, BOOLEAN, CELL, HEX, IMSI, INTEGER, NULL, OCTETS, POSITION, choice, decode, encode, enumerated, field, listOf,
  opt, sequence, versions,
} from '../lib/schema.js';
import { readUssd, writeUssd } from './text.js';

// ---- shared pieces ---------------------------------------------------------------------

const SUBSCRIBER = choice(field('imsi', IMSI, { tag: 0 }), field('msisdn', ADDRESS, { tag: 1 }));

const WANTED = sequence(
  opt('locationInformation', NULL, 0), opt('subscriberState', NULL, 1), opt('currentLocation', NULL, 3),
  opt('requestedDomain', enumerated(['calls', 'data']), 4), opt('imei', NULL, 6), opt('msClassmark', NULL, 5),
  opt('numberPortability', NULL, 7),
);

const LOCATION = sequence(
  opt('ageInMinutes', INTEGER), opt('position', POSITION, 0), opt('vlrNumber', ADDRESS, 1), opt('locationNumber', HEX, 2),
  opt('cell', choice(field('id', CELL, { tag: 0 }), field('area', CELL, { tag: 1 })), 3),
  opt('mscNumber', ADDRESS, 6), opt('positionGeodetic', HEX, 7), opt('justPaged', NULL, 8), opt('serviceArea', NULL, 9),
);

const LOCATION_DATA = sequence(
  opt('cell', choice(field('id', CELL, { tag: 0 }), field('area', CELL, { tag: 1 })), 0), opt('routingArea', HEX, 1),
  opt('position', POSITION, 2), opt('sgsnNumber', ADDRESS, 3),
);

const STATE = choice(
  field('idle', NULL, { tag: 0 }), field('busy', NULL, { tag: 1 }), field('notProvided', NULL, { tag: 2 }),
  field('notReachable', enumerated(['msPurged', 'imsiDetached', 'restrictedArea', 'notRegistered'])),
);

const SUBSCRIBER_INFO = sequence(
  opt('location', LOCATION, 0), opt('state', STATE, 1), opt('locationData', LOCATION_DATA, 3), opt('imei', HEX, 5),
);

const SERVICE = choice(field('bearer', HEX, { tag: 2 }), field('teleservice', HEX, { tag: 3 }));
const EMPTY = sequence(); // also used for parts whose content does not matter here

/** CAMEL trigger: "before you connect a call, ask this control point what to do." */
const CALL_TRIGGERS = sequence(
  field('triggers', listOf(sequence(
    field('when', enumerated([, , 'collectedInfo', , 'routeSelectFailure'])), field('serviceKey', INTEGER), field('controlPoint', ADDRESS, { tag: 0 }),
    field('ifUnreachable', enumerated(['continue', 'release']), { tag: 1 }),
  ))),
  opt('camelPhase', INTEGER, 0), opt('notify', NULL, 1), opt('active', NULL, 2),
);

const SMS_TRIGGERS = sequence(
  opt('triggers', listOf(sequence(
    field('when', INTEGER, { tag: 0 }), field('serviceKey', INTEGER, { tag: 1 }), field('controlPoint', ADDRESS, { tag: 2 }),
    field('ifUnreachable', INTEGER, { tag: 3 }),
  )), 0),
  opt('camelPhase', INTEGER, 1),
);

const TRIPLET = sequence(field('rand', HEX), field('sres', HEX), field('kc', HEX));
const QUINTET = sequence(field('rand', HEX), field('xres', HEX), field('ck', HEX), field('ik', HEX), field('autn', HEX));

const FORWARDING = sequence(
  opt('service', HEX),
  opt('features', listOf(sequence(
    opt('basicService', SERVICE), opt('status', HEX, 4), opt('forwardedTo', ADDRESS, 5), opt('subaddress', HEX, 8),
    opt('options', HEX, 6), opt('noReplySeconds', INTEGER, 7),
  ))),
);
const SERVICE_RESULT = choice(
  field('forwarding', FORWARDING, { tag: 0 }), field('barring', EMPTY, { tag: 1 }), field('group', EMPTY, { tag: 2 }),
  field('data', EMPTY, { tag: 3 }), field('priority', EMPTY, { tag: 4 }),
);
const SERVICE_REQUEST = sequence(field('service', HEX), opt('basicService', SERVICE));

const USSD = sequence(
  field('coding', HEX), field('text', OCTETS), opt('alerting', HEX), opt('msisdn', ADDRESS, 0),
);

const SM_TO = choice(
  field('imsi', IMSI, { tag: 0 }), field('lmsi', HEX, { tag: 1 }), field('smsc', ADDRESS, { tag: 4 }), field('none', NULL, { tag: 5 }),
);
const SM_FROM = choice(field('msisdn', ADDRESS, { tag: 2 }), field('smsc', ADDRESS, { tag: 4 }), field('none', NULL, { tag: 5 }));
const SHORT_MESSAGE = [field('to', SM_TO), field('from', SM_FROM), field('message', OCTETS), opt('more', NULL)];

const HLR_REPLY = versions(field('v3', sequence(field('hlrNumber', ADDRESS))), field('hlrNumber', ADDRESS));
const JUST_IMSI = field('imsi', IMSI); // older versions send nothing but the IMSI

// ---- operations ------------------------------------------------------------------------

/** code: [name, short name used in reports, argument, result, application context numbers] */
const TABLE = {
  2: ['updateLocation', 'UL', versions(field('v3', sequence(
    field('imsi', IMSI), field('mscNumber', ADDRESS, { tag: 1 }), field('vlrNumber', ADDRESS), opt('lmsi', HEX, 10),
    opt('vlrCapability', sequence(opt('camelPhases', HEX, 0)), 6), opt('informPrevious', NULL, 11),
  ))), HLR_REPLY, [1]],
  3: ['cancelLocation', 'CL', versions(field('v3', sequence(
    field('identity', choice(field('imsi', IMSI), field('both', sequence(field('imsi', IMSI), field('lmsi', HEX))))),
    opt('reason', enumerated(['updateProcedure', 'subscriptionWithdraw', 'initialAttach'])),
    opt('newMsc', ADDRESS, 3), opt('newVlr', ADDRESS, 4),
  ), { tag: 3 }), JUST_IMSI, field('v2', sequence(field('imsi', IMSI), field('lmsi', HEX)))), EMPTY, [2]],
  4: ['provideRoamingNumber', 'PRN', sequence(
    field('imsi', IMSI, { tag: 0 }), field('mscNumber', ADDRESS, { tag: 1 }), opt('msisdn', ADDRESS, 2), opt('lmsi', HEX, 4),
    opt('gmscAddress', ADDRESS, 8), opt('callReference', HEX, 9),
  ), versions(field('v3', sequence(field('roamingNumber', ADDRESS))), field('roamingNumber', ADDRESS)), [3]],
  5: ['noteSubscriberDataModified', 'NSDM', EMPTY, EMPTY, [22]],
  7: ['insertSubscriberData', 'ISD', sequence(
    opt('imsi', IMSI, 0), opt('msisdn', ADDRESS, 1), opt('category', HEX, 2),
    opt('status', enumerated(['serviceGranted', 'operatorDeterminedBarring']), 3), opt('bearerServices', listOf(HEX), 4),
    opt('teleservices', listOf(HEX), 6), opt('provisionedServices', listOf(SERVICE_RESULT), 7), opt('barring', EMPTY, 8),
    opt('roamingRestricted', NULL, 9),
    opt('camel', sequence(opt('callTriggers', CALL_TRIGGERS, 0), opt('smsTriggers', SMS_TRIGGERS, 6), opt('incomingTriggers', EMPTY, 7)), 13),
    opt('dataSubscription', EMPTY, 16), opt('networkAccess', enumerated(['both', 'callsOnly', 'dataOnly']), 24),
  ), sequence(opt('teleservices', listOf(HEX), 1), opt('camelPhases', HEX, 6)), [16, 1, 32]],
  8: ['deleteSubscriberData', 'DSD', sequence(
    field('imsi', IMSI, { tag: 0 }), opt('basicServices', listOf(SERVICE), 1), opt('services', listOf(HEX), 2),
    opt('roamingRestricted', NULL, 4), opt('camelWithdrawn', NULL, 9),
  ), EMPTY, [16]],
  10: ['registerSS', 'REGSS', sequence(
    field('service', HEX), opt('basicService', SERVICE), opt('forwardedTo', ADDRESS, 4), opt('subaddress', HEX, 6),
    opt('noReplySeconds', INTEGER, 5),
  ), SERVICE_RESULT, [18]],
  11: ['eraseSS', 'ERASS', SERVICE_REQUEST, SERVICE_RESULT, [18]],
  12: ['activateSS', 'ACTSS', SERVICE_REQUEST, SERVICE_RESULT, [18]],
  13: ['deactivateSS', 'DEASS', SERVICE_REQUEST, SERVICE_RESULT, [18]],
  14: ['interrogateSS', 'INTSS', SERVICE_REQUEST, undefined, [18]],
  15: ['authenticationFailureReport', 'AFR', sequence(field('imsi', IMSI), opt('cause', INTEGER)), EMPTY, [39]],
  22: ['sendRoutingInfo', 'SRI', sequence(
    field('msisdn', ADDRESS, { tag: 0 }), opt('forwardings', INTEGER, 2), opt('kind', enumerated(['basicCall', 'forwarding']), 3),
    opt('gmscAddress', ADDRESS, 6), opt('callReference', HEX, 7),
  ), versions(field('v3', sequence(
    opt('imsi', IMSI, 9), opt('roamingNumber', ADDRESS), opt('subscriberInfo', SUBSCRIBER_INFO, 7), opt('vmscAddress', ADDRESS, 2),
    opt('msisdn', ADDRESS, 12),
  ), { tag: 3 }), field('v2', sequence(field('imsi', IMSI), opt('roamingNumber', ADDRESS)))), [5]],
  23: ['updateGprsLocation', 'UGL', sequence(
    field('imsi', IMSI), field('sgsnNumber', ADDRESS), field('sgsnAddress', HEX),
  ), sequence(field('hlrNumber', ADDRESS)), [32]],
  24: ['sendRoutingInfoForGprs', 'SRIGPRS', sequence(
    field('imsi', IMSI, { tag: 0 }), opt('ggsnAddress', HEX, 1), field('ggsnNumber', ADDRESS, { tag: 2 }),
  ), sequence(field('sgsnAddress', HEX, { tag: 0 }), opt('ggsnAddress', HEX, 1), opt('notReachable', INTEGER, 2)), [33]],
  37: ['reset', 'RESET', sequence(opt('hlrNumber', ADDRESS), opt('hlrList', listOf(HEX))), undefined, [10]],
  43: ['checkIMEI', 'CIMEI', versions(field('imei', HEX), field('v3', sequence(field('imei', HEX), field('wanted', BITS)))), undefined, [13]],
  44: ['mt-forwardSM', 'MTFSM', sequence(...SHORT_MESSAGE), sequence(opt('message', OCTETS)), [25]],
  45: ['sendRoutingInfoForSM', 'SRISM', sequence(
    field('msisdn', ADDRESS, { tag: 0 }), field('priority', BOOLEAN, { tag: 1 }), field('serviceCentre', ADDRESS, { tag: 2 }),
    opt('gprsSupport', NULL, 7), opt('messageType', INTEGER, 8), opt('notIntended', enumerated(['onlyImsi', 'onlyNetwork']), 10),
    opt('imsi', IMSI, 12),
  ), sequence(
    field('imsi', IMSI),
    field('route', sequence(
      opt('roamingNumber', ADDRESS, 0), opt('mscNumber', ADDRESS, 1), opt('lmsi', HEX), opt('isSgsn', NULL, 5),
      opt('second', choice(field('mscNumber', ADDRESS, { tag: 0 }), field('sgsnNumber', ADDRESS, { tag: 1 })), 6),
    ), { tag: 0 }),
  ), [20]],
  46: ['mo-forwardSM', 'MOFSM', sequence(...SHORT_MESSAGE, opt('imsi', IMSI)), sequence(opt('message', OCTETS)), [21, 25]],
  47: ['reportSM-DeliveryStatus', 'RSDS', sequence(
    field('msisdn', ADDRESS), field('serviceCentre', ADDRESS),
    opt('outcome', enumerated(['memoryCapacityExceeded', 'absentSubscriber', 'successfulTransfer'])), opt('imsi', IMSI, 9),
  ), undefined, [20]],
  48: ['noteSubscriberPresent', 'NSP', versions(JUST_IMSI), EMPTY, [24]],
  50: ['activateTraceMode', 'ATRACE', sequence(opt('imsi', IMSI, 0), opt('reference', HEX, 1), opt('kind', INTEGER, 2)), EMPTY, [17, 1, 32]],
  55: ['sendIdentification', 'SI', versions(field('tmsi', HEX), field('v3', sequence(field('tmsi', HEX)))), undefined, [15]],
  56: ['sendAuthenticationInfo', 'SAI', versions(field('v3', sequence(
    field('imsi', IMSI, { tag: 0 }), field('vectors', INTEGER), opt('noSegments', NULL), opt('immediate', NULL, 1),
    opt('resynchronise', sequence(field('rand', HEX), field('auts', HEX))),
    opt('nodeType', enumerated(['vlr', 'sgsn', 'sCSCF', 'bsf', 'gan-aaa', 'wlan-aaa', 'mme']), 3),
  )), JUST_IMSI), versions(field('v3', sequence(
    opt('sets', choice(field('triplets', listOf(TRIPLET), { tag: 0 }), field('quintets', listOf(QUINTET), { tag: 1 }))),
  ), { tag: 3 }), field('triplets', listOf(TRIPLET))), [14]],
  57: ['restoreData', 'RD', sequence(field('imsi', IMSI), opt('lmsi', HEX)), sequence(field('hlrNumber', ADDRESS), opt('notReachable', NULL)), [1]],
  58: ['sendIMSI', 'SIMSI', versions(field('msisdn', ADDRESS)), versions(field('imsi', IMSI)), [26]],
  59: ['processUnstructuredSS-Request', 'USSD', USSD, sequence(field('coding', HEX), field('text', OCTETS)), [19]],
  60: ['unstructuredSS-Request', 'USSR', USSD, sequence(field('coding', HEX), field('text', OCTETS)), [19]],
  61: ['unstructuredSS-Notify', 'USSN', USSD, EMPTY, [19]],
  62: ['anyTimeSubscriptionInterrogation', 'ATSI', sequence(
    field('subscriber', SUBSCRIBER, { tag: 0 }), opt('wanted', EMPTY, 1), field('serviceControl', ADDRESS, { tag: 2 }),
  ), undefined, [43]],
  64: ['alertServiceCentre', 'ASC', sequence(field('msisdn', ADDRESS), field('serviceCentre', ADDRESS)), EMPTY, [23]],
  65: ['anyTimeModification', 'ATM', sequence(
    field('subscriber', SUBSCRIBER, { tag: 0 }), field('serviceControl', ADDRESS, { tag: 1 }),
    opt('forwarding', sequence(field('service', HEX, { tag: 0 }), opt('basicService', SERVICE, 1), opt('status', HEX, 2), opt('forwardedTo', ADDRESS, 3)), 2),
  ), undefined, [43]],
  66: ['readyForSM', 'RSM', sequence(field('imsi', IMSI, { tag: 0 }), field('reason', enumerated(['present', 'memoryAvailable']))), EMPTY, [24]],
  67: ['purgeMS', 'PMS', versions(
    field('v3', sequence(field('imsi', IMSI), opt('vlrNumber', ADDRESS, 0), opt('sgsnNumber', ADDRESS, 1)), { tag: 3 }),
    JUST_IMSI, field('v2', sequence(field('imsi', IMSI), opt('vlrNumber', ADDRESS))),
  ), EMPTY, [27]],
  70: ['provideSubscriberInfo', 'PSI', sequence(
    field('imsi', IMSI, { tag: 0 }), opt('lmsi', HEX, 1), field('wanted', WANTED, { tag: 2 }),
  ), sequence(field('subscriberInfo', SUBSCRIBER_INFO)), [28]],
  71: ['anyTimeInterrogation', 'ATI', sequence(
    field('subscriber', SUBSCRIBER, { tag: 0 }), field('wanted', WANTED, { tag: 1 }), field('serviceControl', ADDRESS, { tag: 3 }),
  ), sequence(field('subscriberInfo', SUBSCRIBER_INFO)), [29]],
  83: ['provideSubscriberLocation', 'PSL', sequence(
    field('kind', sequence(field('estimate', INTEGER, { tag: 0 }))), field('mlcNumber', ADDRESS), opt('client', EMPTY, 0),
    opt('privacyOverride', NULL, 1), opt('imsi', IMSI, 2), opt('msisdn', ADDRESS, 3),
  ), sequence(field('position', POSITION), opt('ageInMinutes', INTEGER, 0)), [38]],
  85: ['sendRoutingInfoForLCS', 'SRILCS', sequence(
    field('mlcNumber', ADDRESS, { tag: 0 }), field('subscriber', SUBSCRIBER, { tag: 1 }),
  ), sequence(field('subscriber', SUBSCRIBER, { tag: 0 }), field('route', sequence(field('mscNumber', ADDRESS)), { tag: 1 })), [37]],
};

/** Named only: these belong inside one network, so the name is all a detector needs. */
const OTHERS = {
  6: 'resumeCallHandling', 9: 'sendParameters', 16: 'notifySS', 17: 'registerPassword', 18: 'getPassword', 19: 'processUnstructuredSS-Data',
  20: 'releaseResources', 21: 'mt-ForwardSM-VGCS', 25: 'failureReport', 26: 'noteMsPresentForGprs', 28: 'performHandover',
  29: 'sendEndSignal', 30: 'performSubsequentHandover', 31: 'provideSIWFSNumber', 32: 'sIWFSSignallingModify', 33: 'processAccessSignalling',
  34: 'forwardAccessSignalling', 35: 'noteInternalHandover', 36: 'cancelVcsgLocation', 38: 'forwardCheckSS', 39: 'prepareGroupCall',
  40: 'sendGroupCallEndSignal', 41: 'processGroupCallSignalling', 42: 'forwardGroupCallSignalling',
  49: 'alertServiceCentreWithoutResult', 51: 'deactivateTraceMode', 52: 'traceSubscriberActivity', 53: 'updateVcsgLocation',
  54: 'beginSubscriberActivity', 63: 'informServiceCentre', 68: 'prepareHandover', 69: 'prepareSubsequentHandover', 72: 'ss-InvocationNotification',
  73: 'setReportingState', 74: 'statusReport', 75: 'remoteUserFree', 76: 'registerCC-Entry', 77: 'eraseCC-Entry', 84: 'sendGroupCallInfo',
  86: 'subscriberLocationReport', 87: 'ist-Alert', 88: 'ist-Command', 89: 'noteMM-Event',
};

export const OPERATIONS = {};
for (const [code, [name, short, args, result, contexts]] of Object.entries(TABLE)) {
  OPERATIONS[code] = { code: +code, name, short, args, result, contexts };
}
for (const [code, name] of Object.entries(OTHERS)) OPERATIONS[code] = { code: +code, name, short: name, contexts: [] };

export const ERRORS = {
  1: 'unknownSubscriber', 3: 'unknownMSC', 5: 'unidentifiedSubscriber', 6: 'absentSubscriberSM', 7: 'unknownEquipment', 8: 'roamingNotAllowed',
  9: 'illegalSubscriber', 10: 'bearerServiceNotProvisioned', 11: 'teleserviceNotProvisioned', 12: 'illegalEquipment', 13: 'callBarred',
  14: 'forwardingViolation', 16: 'illegalSS-Operation', 17: 'ss-ErrorStatus', 18: 'ss-NotAvailable', 19: 'ss-SubscriptionViolation',
  20: 'ss-Incompatibility', 21: 'facilityNotSupported', 27: 'absentSubscriber', 31: 'subscriberBusyForMT-SMS', 32: 'sm-DeliveryFailure',
  33: 'messageWaitingListFull', 34: 'systemFailure', 35: 'dataMissing', 36: 'unexpectedDataValue', 39: 'noRoamingNumberAvailable',
  44: 'numberChanged', 49: 'ati-NotAllowed', 51: 'resourceLimitation', 52: 'unauthorizedRequestingNetwork', 53: 'unauthorizedLCSClient',
  54: 'positionMethodFailure', 60: 'atsi-NotAllowed', 61: 'atm-NotAllowed', 62: 'informationNotAvailable', 71: 'unknownAlphabet', 72: 'ussd-Busy',
};

/**
 * Services ("application contexts") as listed in TS 29.002: [name, oldest version, newest version].
 * A conversation starts by naming the service it is about.
 */
export const SERVICES = {
  1: ['networkLocUp', 1, 3], 2: ['locationCancellation', 1, 3], 3: ['roamingNumberEnquiry', 1, 3], 4: ['istAlerting', 3, 3],
  5: ['locationInfoRetrieval', 1, 3], 6: ['callControlTransfer', 3, 4], 7: ['reporting', 3, 3], 8: ['callCompletion', 3, 3],
  9: ['serviceTermination', 3, 3], 10: ['reset', 1, 2], 11: ['handoverControl', 1, 3], 12: ['sIWFSAllocation', 3, 3],
  13: ['equipmentMngt', 1, 3], 14: ['infoRetrieval', 1, 3], 15: ['interVlrInfoRetrieval', 2, 3], 16: ['subscriberDataMngt', 1, 3],
  17: ['tracing', 1, 3], 18: ['networkFunctionalSs', 1, 2], 19: ['networkUnstructuredSs', 2, 2], 20: ['shortMsgGateway', 1, 3],
  21: ['shortMsgMO-Relay', 1, 3], 22: ['subscriberDataModificationNotification', 3, 3], 23: ['shortMsgAlert', 1, 2],
  24: ['mwdMngt', 1, 3], 25: ['shortMsgMT-Relay', 2, 3], 26: ['imsiRetrieval', 2, 2], 27: ['msPurging', 2, 3],
  28: ['subscriberInfoEnquiry', 3, 3], 29: ['anyTimeInfoEnquiry', 3, 3], 31: ['groupCallControl', 3, 3],
  32: ['gprsLocationUpdate', 3, 3], 33: ['gprsLocationInfoRetrieval', 3, 4], 34: ['failureReport', 3, 3], 35: ['gprsNotify', 3, 3],
  36: ['ss-InvocationNotification', 3, 3], 37: ['locationSvcGateway', 3, 3], 38: ['locationSvcEnquiry', 3, 3],
  39: ['authenticationFailureReport', 3, 3], 40: ['secureTransportHandling', 3, 3], 41: ['shortMsgMT-Relay-VGCS', 3, 3],
  42: ['mm-EventReporting', 3, 3], 43: ['anyTimeInfoHandling', 3, 3], 44: ['resourceManagement', 3, 3], 45: ['groupCallInfoRetrieval', 3, 3],
  46: ['vcsgLocationUpdate', 3, 3], 47: ['vcsgLocationCancellation', 3, 3],
};

const CONTEXT_PREFIX = '0.4.0.0.1.0.';

/** The name of a service on the wire. Uses the nearest version that exists. */
export function contextOid(number, version = 3) {
  const [, oldest, newest] = SERVICES[number];
  return `${CONTEXT_PREFIX}${number}.${Math.min(newest, Math.max(oldest, version))}`;
}

/** "0.4.0.0.1.0.29.3" -> { number: 29, version: 3 }, or null when it is not a MAP service. */
export function readContext(oid) {
  if (!oid?.startsWith(CONTEXT_PREFIX)) return null;
  const [number, version] = oid.slice(CONTEXT_PREFIX.length).split('.').map(Number);
  return number < 50 ? { number, version } : null; // from 50 on it is CAMEL
}

export const contextName = (oid) => {
  const cx = readContext(oid);
  return cx ? `${SERVICES[cx.number]?.[0] ?? 'unknown service'}, version ${cx.version}` : oid;
};

/**
 * Decode one TCAP part into a plain object. `code` must be given for results, because an empty
 * result does not repeat it.
 */
export function readMap(b, part, code, cx) {
  const op = OPERATIONS[code];
  const title = { invoke: 'Request', result: 'Answer', error: 'Error', reject: 'Rejected' }[part.kind] ?? 'Unknown part';
  const kids = branch(cx.tree, `MAP ${title.toLowerCase()}`, part.at, part.end, part.kind === 'error' ? ERRORS[part.code] ?? part.code : op?.name ?? code ?? '');
  if (part.codeAt && part.kind !== 'error') branch(kids, 'Operation', ...part.codeAt, `${part.code} ${op?.name ?? ''}`);
  const type = part.kind === 'invoke' ? op?.args : part.kind === 'result' ? op?.result : undefined;
  if (!type) return {};
  if (!part.param) {
    if (part.kind === 'invoke' && type !== EMPTY) cx.notes.push({ code: 'missing', at: part.at, field: 'argument' });
    return {};
  }
  const value = decode(type, b, part.param, { notes: cx.notes, tree: kids }, 'data');
  if (value.text) {
    value.text = readUssd(value.text, value.coding);
    const node = kids && findBranch(kids, 'text');
    if (node) node.value = value.text;
  }
  return value;
}

/** Simulator only: encode an argument or a result. `longTags` hides fields, see lib/ber.js. */
export function writeMap(code, kind, value, longTags) {
  const op = OPERATIONS[code];
  const type = kind === 'invoke' ? op?.args : op?.result;
  if (!type) throw new DecodeError(`no schema for operation ${code}`);
  if (value === undefined) return concat();
  const ready = typeof value.text === 'string' ? { ...value, ...writeUssd(value.text) } : value;
  return encode(type, ready, { longTags });
}
