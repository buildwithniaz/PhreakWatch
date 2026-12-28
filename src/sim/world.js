// The people and places of the simulator. Everything here is invented:
//
// - Shapla Mobile uses network code 470-99 and numbers starting +880 10, both unused in Bangladesh.
// - Partner operators have made-up names, and node addresses with a national part starting with 0,
//   which no real phone number has.
// - Attackers sit in places that do not exist, with calling codes nobody has (+990, +997, +999).

import { addCountry } from '../lib/geo.js';
import { realmFor } from '../protocol/diameter.js';

const NOWHERE = [
  { id: 'X1', name: 'Atlantis', calling: ['990'], mcc: ['990'], lat: 33, lon: -31, radius: 0, invented: true },
  { id: 'X2', name: 'Null Island', calling: ['999'], mcc: ['999'], lat: 0, lon: 0, radius: 0, invented: true },
  { id: 'X3', name: 'Nowhere Island', calling: ['997'], mcc: ['997'], lat: 18, lon: 88.5, radius: 0, invented: true },
];
for (const place of NOWHERE) addCountry(place);

export const HOME = {
  id: 'shapla', name: 'Shapla Mobile', country: 'BD', mcc: '470', mnc: '99', imsi: '47099', number: '88010', gt: '8801099',
  realm: realmFor('470', '99'),
};

/** One switching centre per division. Cells: [name, area code, cell number, latitude, longitude]. */
export const DIVISIONS = [
  { name: 'Dhaka', cells: [['Gulshan', 1201, 4101, 23.7925, 90.4078], ['Motijheel', 1202, 4215, 23.733, 90.4172], ['Mirpur', 1203, 4388, 23.8223, 90.3654], ['Uttara', 1204, 4472, 23.8759, 90.3795], ['Dhanmondi', 1205, 4530, 23.7461, 90.3742]] },
  { name: 'Chattogram', cells: [['Agrabad', 1301, 5101, 22.3249, 91.8117], ['Patenga', 1302, 5202, 22.2352, 91.7914], ["Cox's Bazar", 1303, 5310, 21.4272, 92.0058]] },
  { name: 'Khulna', cells: [['Khulna Sadar', 1401, 6101, 22.8456, 89.5403], ['Jashore', 1402, 6205, 23.1664, 89.2081]] },
  { name: 'Rajshahi', cells: [['Rajshahi City', 1501, 7101, 24.3745, 88.6042], ['Bogura', 1502, 7203, 24.8465, 89.3773]] },
  { name: 'Sylhet', cells: [['Sylhet City', 1601, 8101, 24.8949, 91.8687], ['Sreemangal', 1602, 8204, 24.3065, 91.7296]] },
  { name: 'Barishal', cells: [['Barishal City', 1701, 9101, 22.701, 90.3535]] },
  { name: 'Rangpur', cells: [['Rangpur City', 1801, 2101, 25.7439, 89.2752], ['Dinajpur', 1802, 2206, 25.6279, 88.6332]] },
  { name: 'Mymensingh', cells: [['Mymensingh City', 1901, 3101, 24.7471, 90.4203]] },
];

const partner = (id, name, country, calling, mcc, mnc, travel, border = false) => ({
  id, name, country, mcc, mnc, imsi: mcc + mnc, number: `${calling}01`, gt: `${calling}00`, realm: realmFor(mcc, mnc), travel, border,
});

/** Roaming partners. `travel` is how often trips go there, `border` marks a land border. */
export const PARTNERS = [
  partner('ganga', 'Ganga Cellular', 'IN', '91', '404', '99', 9, true),
  partner('irrawaddy', 'Irrawaddy Tel', 'MM', '95', '414', '99', 1, true),
  partner('dune', 'Dune Mobile', 'AE', '971', '424', '99', 7),
  partner('najd', 'Najd Telecom', 'SA', '966', '420', '99', 7),
  partner('hibiscus', 'Hibiscus Mobile', 'MY', '60', '502', '99', 6),
  partner('merlion', 'Merlion Mobile', 'SG', '65', '525', '99', 4),
  partner('albion', 'Albion Wireless', 'GB', '44', '234', '99', 3),
  partner('liberty', 'Liberty Cell', 'US', '1', '310', '999', 2),
];

/**
 * A small operator that has a roaming agreement with Shapla and rents its addresses to anybody
 * who pays. Researchers have described this pattern, called global title leasing.
 */
export const LEASER = partner('atlantis', 'Atlantis Telecom', 'X1', '990', '990', '01', 0);
/** The same kind of operator, but so close to Bangladesh that a quick trip there is believable. */
export const NEAR_LEASER = partner('nowhere', 'Nowhere Island Telecom', 'X3', '997', '997', '01', 0);
/** An operator without any agreement. */
export const STRANGER = partner('null', 'Null Island Networks', 'X2', '999', '999', '99', 0);

export const OPERATORS = [HOME, ...PARTNERS, LEASER, NEAR_LEASER, STRANGER];

const FIRST = ['Nusrat', 'Rafiq', 'Ayesha', 'Tanvir', 'Farhana', 'Imran', 'Sadia', 'Kamal', 'Mitu', 'Arif', 'Rumana', 'Shafiq', 'Lamia', 'Jahid', 'Priya', 'Hasan'];
export const personName = (random) => random.pick(FIRST);

/** What PhreakWatch is told about the network it protects. The same format as a real profile. */
export const PROFILE = {
  name: HOME.name,
  country: HOME.country,
  imsi: [HOME.imsi],
  numbers: [HOME.number],
  addresses: [HOME.gt],
  realms: [HOME.realm],
  outside: { ip: ['203.0.113.'] },
  places: NOWHERE,
  partners: [...PARTNERS, LEASER, NEAR_LEASER].map((p) => ({ name: p.name, country: p.country, imsi: [p.imsi], addresses: [p.gt], realms: [p.realm] })),
};
