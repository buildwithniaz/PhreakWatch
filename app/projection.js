// Where a place on earth lands on the two maps of the page. tools/build-map.mjs uses the same
// functions, so that the outlines and the points fit together.

const RADIANS = Math.PI / 180;

/** World map, Gall stereographic. 1000 units show 330 degrees, from 115 west to 215 east. */
const WEST = -115;
const PER_DEGREE = 1000 / 330;
const RADIUS = (PER_DEGREE / RADIANS) * Math.SQRT2;
const NORTH = 60;
const stretch = (lat) => RADIUS * (1 + Math.SQRT1_2) * Math.tan((lat * RADIANS) / 2);

export const WORLD_SIZE = [1000, Math.round(stretch(NORTH) + stretch(33))];
/** Once around the earth, in units. */
export const WORLD_TURN = 360 * PER_DEGREE;
export const worldPoint = (lat, lon) => [(lon - WEST) * PER_DEGREE, stretch(NORTH) - stretch(lat)];

/** Bangladesh, enlarged. The middle of the country is 0,0 and a degree of latitude is 41 units. */
const MIDDLE = [23.68, 90.36];
const ZOOM = 41;
export const HOME_RADIUS = 152;
export const homePoint = (lat, lon) => [(lon - MIDDLE[1]) * Math.cos(MIDDLE[0] * RADIANS) * ZOOM, (MIDDLE[0] - lat) * ZOOM];
