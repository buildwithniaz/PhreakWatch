// Two simple filters to compare PhreakWatch with. They work like the first two categories in public
// guides (GSMA FS.11) and in the open source firewall SigFW: a list of operations that should never
// come from outside, and a check that some others come from the home network of the customer.
//
// Like many real filters they look at the first operation of a message and read the identity of the
// customer only in its normal form. What they cannot read, they let pass. An attack seen in the wild
// since 2024 used exactly this gap (see docs/ATTACKS.md, "hidden-field").

const range = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => from + i);

/** SS7 operation codes that SigFW blocks from other networks by default (its category 1). */
const FORBIDDEN = new Set([5, 6, 9, 16, 20, 21, 22, ...range(24, 35), ...range(39, 43), 50, 51, 52, 55, 58, 62, 65, 68, 69, 71, 72, ...range(76, 86), ...range(109, 126)]);
/** Diameter commands that roaming partners need (the S6a interface). Everything else is forbidden. */
const S6A = new Set(range(316, 323));
/** Only for the home network: SS7 operations (category 2 of SigFW) and Diameter commands. */
const HOME_ONLY = new Set([3, 4, 7, 8, 70]);
const HOME_ONLY_4G = new Set([317, 319, 320, 322]);

/** Returns the names of the filters that would stop this message. */
export function simpleFilters(message, profile) {
  const sender = profile.networkOf(message.from);
  if (sender.home || (!message.from.gt && !message.from.host && !message.from.realm)) return [];
  const ask = message.parts.find((part) => part.kind !== 'result');
  if (ask?.kind !== 'invoke' || ask.global) return [];
  const lte = message.proto === 'Diameter';
  if (lte ? !S6A.has(ask.code) : FORBIDDEN.has(ask.code)) return ['list', 'home'];
  if (!(lte ? HOME_ONLY_4G : HOME_ONLY).has(ask.code)) return [];
  const imsi = message.notes.some((note) => note.code === 'long-tag') ? '' : message.target || ask.data.imsi || ask.data.identity?.imsi;
  if (!imsi || profile.same(profile.networkOfImsi(imsi), sender)) return [];
  return ['home'];
}
