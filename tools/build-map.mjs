// Makes app/geo.js, the outlines for the two maps on the page. Reads the original files of
// Natural Earth (public domain, https://www.naturalearthdata.com), unpacked into one folder:
//   ne_110m_land, ne_10m_admin_0_countries, ne_10m_rivers_lake_centerlines
//
//   node tools/build-map.mjs <folder>

import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { HOME_RADIUS, homePoint, worldPoint } from '../app/projection.js';

const [, , folder] = process.argv;
if (!folder) {
  console.error('Usage: node tools/build-map.mjs <folder with the Natural Earth files>');
  process.exit(2);
}

// ---- reading shapefiles ----------------------------------------------------------------

/** All shapes of one file as [{ fields, lines }], where a line is a list of [lon, lat]. */
function shapes(name) {
  const shp = readFileSync(join(folder, `${name}.shp`));
  const table = readTable(readFileSync(join(folder, `${name}.dbf`)));
  const out = [];
  for (let at = 100; at < shp.length;) {
    const size = shp.readInt32BE(at + 4) * 2;
    const start = at + 8;
    at = start + size;
    const lines = [];
    if (shp.readInt32LE(start) !== 0) {
      const parts = shp.readInt32LE(start + 36);
      const points = shp.readInt32LE(start + 40);
      const from = Array.from({ length: parts }, (_, i) => shp.readInt32LE(start + 44 + i * 4));
      const base = start + 44 + parts * 4;
      from.forEach((first, i) => {
        const line = [];
        for (let p = first; p < (from[i + 1] ?? points); p++) line.push([shp.readDoubleLE(base + p * 16), shp.readDoubleLE(base + p * 16 + 8)]);
        lines.push(line);
      });
    }
    out.push({ fields: table[out.length], lines });
  }
  return out;
}

function readTable(dbf) {
  const [count, header, size] = [dbf.readUInt32LE(4), dbf.readUInt16LE(8), dbf.readUInt16LE(10)];
  const columns = [];
  for (let at = 32, offset = 1; dbf[at] !== 0x0d; at += 32) {
    columns.push({ name: dbf.toString('latin1', at, at + 11).replace(/\0.*$/, ''), offset, width: dbf[at + 16] });
    offset += dbf[at + 16];
  }
  return Array.from({ length: count }, (_, row) => Object.fromEntries(columns.map(({ name, offset, width }) => {
    const at = header + row * size + offset;
    return [name, dbf.toString('utf8', at, at + width).trim()];
  })));
}

// ---- drawing ---------------------------------------------------------------------------

/** Cut a ring to a box, side by side (Sutherland and Hodgman). */
function clip(ring, [left, top, right, bottom]) {
  const sides = [
    [(p) => p[0] >= left, (a, b) => cross(a, b, 0, left)], [(p) => p[0] <= right, (a, b) => cross(a, b, 0, right)],
    [(p) => p[1] >= top, (a, b) => cross(a, b, 1, top)], [(p) => p[1] <= bottom, (a, b) => cross(a, b, 1, bottom)],
  ];
  let points = ring;
  for (const [inside, meet] of sides) {
    const next = [];
    points.forEach((p, i) => {
      const before = points.at(i - 1);
      if (inside(p) !== inside(before)) next.push(meet(before, p));
      if (inside(p)) next.push(p);
    });
    points = next;
  }
  return points;
}

function cross(a, b, axis, value) {
  const t = (value - a[axis]) / (b[axis] - a[axis]);
  return axis === 0 ? [value, a[1] + t * (b[1] - a[1])] : [a[0] + t * (b[0] - a[0]), value];
}

/** Leave out points that sit almost on the line between their neighbours (Douglas and Peucker). */
function simplify(points, tolerance) {
  if (points.length < 3) return points;
  const [a, b] = [points[0], points.at(-1)];
  const [dx, dy] = [b[0] - a[0], b[1] - a[1]];
  const length = Math.hypot(dx, dy);
  let worst = 0;
  let index = 0;
  for (let i = 1; i < points.length - 1; i++) {
    const [px, py] = [points[i][0] - a[0], points[i][1] - a[1]];
    // The ends of a closed ring are the same point, so there is no line to measure from.
    const off = length < 1e-9 ? Math.hypot(px, py) : Math.abs(px * dy - py * dx) / length;
    if (off > worst) [worst, index] = [off, i];
  }
  if (worst <= tolerance) return [a, b];
  return [...simplify(points.slice(0, index + 1), tolerance).slice(0, -1), ...simplify(points.slice(index), tolerance)];
}

const area = (ring) => Math.abs(ring.reduce((sum, [x, y], i) => {
  const [u, v] = ring[(i + 1) % ring.length];
  return sum + x * v - u * y;
}, 0)) / 2;

/** SVG path data with one decimal and relative steps, which is short. */
function draw(points, closed) {
  let [x, y] = [0, 0];
  let d = '';
  points.forEach((p, i) => {
    const [nx, ny] = p.map((v) => Math.round(v * 10));
    if (i && nx === x && ny === y) return;
    const [dx, dy] = [nx - x, ny - y].map((v) => String(v / 10).replace(/^(-?)0\./, '$1.'));
    d += i === 0 ? `M${dx} ${dy}l` : `${dx}${dy[0] === '-' ? '' : ' '}${dy} `;
    [x, y] = [nx, ny];
  });
  return d.trim() + (closed ? 'z' : '');
}

function outline(rings, box, tolerance, smallest) {
  return rings.map((ring) => clip(ring, box)).filter((ring) => ring.length > 2 && area(ring) >= smallest)
    .map((ring) => simplify([...ring, ring[0]], tolerance)).filter((ring) => ring.length > 3)
    .map((ring) => draw(ring.slice(0, -1), true)).join('');
}

const project = (lines, point) => lines.map((line) => line.map(([lon, lat]) => point(Math.max(-85, Math.min(84, lat)), lon)));

const land = shapes('ne_110m_land').flatMap((shape) => shape.lines);
const [left, top] = worldPoint(83, -180);
const [right, bottom] = worldPoint(-56, 180);
const WORLD = outline(project(land, worldPoint), [left, top, right, bottom], 0.35, 1.2);

const countries = shapes('ne_10m_admin_0_countries');
const home = countries.find(({ fields }) => fields.ADM0_A3 === 'BGD');
const reach = HOME_RADIUS + 4;
const lens = [-reach, -reach, reach, reach];
const HOME = outline(project(home.lines, homePoint), lens, 0.3, 1);
const near = countries.filter((c) => c !== home && ['IND', 'MMR', 'BTN', 'NPL', 'CHN'].includes(c.fields.ADM0_A3));
const AROUND = outline(near.flatMap((c) => project(c.lines, homePoint)), lens, 0.3, 4);

const inside = ([x, y]) => Math.hypot(x, y) < reach;
const RIVERS = shapes('ne_10m_rivers_lake_centerlines').flatMap((shape) => project(shape.lines, homePoint))
  .flatMap((line) => {
    // Keep only the stretches inside the lens.
    const pieces = [[]];
    for (const point of line) {
      if (inside(point)) pieces.at(-1).push(point);
      else if (pieces.at(-1).length) pieces.push([]);
    }
    return pieces.filter((piece) => piece.length > 1);
  }).map((line) => draw(simplify(line, 0.3), false)).join('');

const text = `// Made by tools/build-map.mjs from Natural Earth data (public domain). Do not edit by hand.
// Coordinates as in projection.js: WORLD on the world map, the others on the enlarged one.
export const WORLD = '${WORLD}';
export const HOME = '${HOME}';
export const AROUND = '${AROUND}';
export const RIVERS = '${RIVERS}';
`;
writeFileSync(new URL('../app/geo.js', import.meta.url), text);
console.log(`app/geo.js: ${(text.length / 1024).toFixed(0)} KiB (world ${(WORLD.length / 1024).toFixed(0)}, home ${(HOME.length / 1024).toFixed(0)}, around ${(AROUND.length / 1024).toFixed(0)}, rivers ${(RIVERS.length / 1024).toFixed(0)})`);
