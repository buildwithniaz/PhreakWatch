// Which country a number or a SIM card belongs to, and how far apart two countries are.

import { COUNTRIES } from '../data/countries.js';
import { kilometres } from './distance.js';

const byId = new Map();
const byCalling = new Map();
const byMcc = new Map();
for (const line of COUNTRIES.trim().split('\n')) {
  const [id, name, calling, mcc, lat, lon, radius] = line.split('|');
  addCountry({ id, name, lat: +lat, lon: +lon, radius: +radius, calling: calling.split(','), mcc: mcc ? mcc.split(',') : [] });
}

/** Also used for the invented places of the simulator. */
export function addCountry(country) {
  byId.set(country.id, country);
  for (const code of country.calling) byCalling.set(code, country);
  for (const code of country.mcc) byMcc.set(code, country);
}

export const country = (id) => byId.get(id);

/** Country of an international number without "+": longest calling code first. */
export function countryOfNumber(digits = '') {
  for (let size = Math.min(4, digits.length); size > 0; size--) {
    const found = byCalling.get(digits.slice(0, size));
    if (found) return found;
  }
  return undefined;
}

export const countryOfImsi = (imsi = '') => byMcc.get(imsi.slice(0, 3));

/**
 * The shortest trip that could possibly lead from one country to the other, in km. Each country
 * is treated as a circle around all of its land, so the answer is never too long.
 */
export function shortestTrip(a, b) {
  if (!a || !b || a === b) return 0;
  return Math.max(0, kilometres(a.lat, a.lon, b.lat, b.lon) - a.radius - b.radius);
}
