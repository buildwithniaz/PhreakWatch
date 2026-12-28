// Rebuilds src/data/countries.js: node tools/build-countries.mjs ne_50m_admin_0_countries.geojson
//
// Calling codes and mobile country codes are the public ITU assignments (E.164 and E.212).
// Positions come from Natural Earth (public domain, https://www.naturalearthdata.com).

import { readFileSync, writeFileSync } from 'node:fs';
import { kilometres } from '../src/lib/distance.js';

const LIST = `
AD Andorra 376 213|AE United Arab Emirates 971 424,430,431|AF Afghanistan 93 412|AG Antigua and Barbuda 1268 344|AI Anguilla 1264 365
AL Albania 355 276|AM Armenia 374 283|AO Angola 244 631|AR Argentina 54 722|AS American Samoa 1684 544|AT Austria 43 232|AU Australia 61 505
AW Aruba 297 363|AZ Azerbaijan 994 400|BA Bosnia and Herzegovina 387 218|BB Barbados 1246 342|BD Bangladesh 880 470|BE Belgium 32 206
BF Burkina Faso 226 613|BG Bulgaria 359 284|BH Bahrain 973 426|BI Burundi 257 642|BJ Benin 229 616|BM Bermuda 1441 350|BN Brunei 673 528
BO Bolivia 591 736|BR Brazil 55 724|BS Bahamas 1242 364|BT Bhutan 975 402|BW Botswana 267 652|BY Belarus 375 257|BZ Belize 501 702
CA Canada 1204,1226,1236,1249,1250,1263,1289,1306,1343,1354,1365,1367,1368,1382,1403,1416,1418,1428,1431,1437,1438,1450,1468,1474,1506,1514,1519,1548,1579,1581,1584,1587,1604,1613,1639,1647,1672,1683,1705,1709,1742,1753,1778,1780,1782,1807,1819,1825,1867,1873,1879,1902,1905 302
CD Congo (Kinshasa) 243 630|CF Central African Republic 236 623|CG Congo (Brazzaville) 242 629|CH Switzerland 41 228|CI Côte d'Ivoire 225 612
CK Cook Islands 682 548|CL Chile 56 730|CM Cameroon 237 624|CN China 86 460,461|CO Colombia 57 732|CR Costa Rica 506 712|CU Cuba 53 368
CV Cape Verde 238 625|CW Curaçao 599 362|CY Cyprus 357 280|CZ Czechia 420 230|DE Germany 49 262|DJ Djibouti 253 638|DK Denmark 45 238
DM Dominica 1767 366|DO Dominican Republic 1809,1829,1849 370|DZ Algeria 213 603|EC Ecuador 593 740|EE Estonia 372 248|EG Egypt 20 602
ER Eritrea 291 657|ES Spain 34 214|ET Ethiopia 251 636|FI Finland 358 244|FJ Fiji 679 542|FK Falkland Islands 500 750|FM Micronesia 691 550
FO Faroe Islands 298 288|FR France 33 208|GA Gabon 241 628|GB United Kingdom 44 234,235|GD Grenada 1473 352|GE Georgia 995 282
GF French Guiana 594 742|GH Ghana 233 620|GI Gibraltar 350 266|GL Greenland 299 290|GM Gambia 220 607|GN Guinea 224 611|GP Guadeloupe 590,596 340
GQ Equatorial Guinea 240 627|GR Greece 30 202|GT Guatemala 502 704|GU Guam 1671 -|GW Guinea-Bissau 245 632|GY Guyana 592 738|HK Hong Kong 852 454
HN Honduras 504 708|HR Croatia 385 219|HT Haiti 509 372|HU Hungary 36 216|ID Indonesia 62 510|IE Ireland 353 272|IL Israel 972 425|IN India 91 404,405,406
IQ Iraq 964 418|IR Iran 98 432|IS Iceland 354 274|IT Italy 39 222|JM Jamaica 1876,1658 338|JO Jordan 962 416|JP Japan 81 440,441|KE Kenya 254 639
KG Kyrgyzstan 996 437|KH Cambodia 855 456|KI Kiribati 686 545|KM Comoros 269 654|KN Saint Kitts and Nevis 1869 356|KP North Korea 850 467
KR South Korea 82 450|KW Kuwait 965 419|KY Cayman Islands 1345 346|KZ Kazakhstan 76,77 401|LA Laos 856 457|LB Lebanon 961 415|LC Saint Lucia 1758 358
LI Liechtenstein 423 295|LK Sri Lanka 94 413|LR Liberia 231 618|LS Lesotho 266 651|LT Lithuania 370 246|LU Luxembourg 352 270|LV Latvia 371 247
LY Libya 218 606|MA Morocco 212 604|MC Monaco 377 212|MD Moldova 373 259|ME Montenegro 382 297|MG Madagascar 261 646|MH Marshall Islands 692 551
MK North Macedonia 389 294|ML Mali 223 610|MM Myanmar 95 414|MN Mongolia 976 428|MO Macau 853 455|MP Northern Mariana Islands 1670 -|MR Mauritania 222 609
MS Montserrat 1664 354|MT Malta 356 278|MU Mauritius 230 617|MV Maldives 960 472|MW Malawi 265 650|MX Mexico 52 334|MY Malaysia 60 502|MZ Mozambique 258 643
NA Namibia 264 649|NC New Caledonia 687 546|NE Niger 227 614|NG Nigeria 234 621|NI Nicaragua 505 710|NL Netherlands 31 204|NO Norway 47 242|NP Nepal 977 429
NR Nauru 674 536|NU Niue 683 555|NZ New Zealand 64 530|OM Oman 968 422|PA Panama 507 714|PE Peru 51 716|PF French Polynesia 689 547|PG Papua New Guinea 675 537
PH Philippines 63 515|PK Pakistan 92 410|PL Poland 48 260|PM Saint Pierre and Miquelon 508 308|PR Puerto Rico 1787,1939 330|PS Palestine 970 -|PT Portugal 351 268
PW Palau 680 552|PY Paraguay 595 744|QA Qatar 974 427|RE Réunion 262 647|RO Romania 40 226|RS Serbia 381 220|RU Russia 7 250|RW Rwanda 250 635
SA Saudi Arabia 966 420|SB Solomon Islands 677 540|SC Seychelles 248 633|SD Sudan 249 634|SE Sweden 46 240|SG Singapore 65 525|SH Saint Helena 290,247 658
SI Slovenia 386 293|SK Slovakia 421 231|SL Sierra Leone 232 619|SM San Marino 378 292|SN Senegal 221 608|SO Somalia 252 637|SR Suriname 597 746
SS South Sudan 211 659|ST São Tomé and Príncipe 239 626|SV El Salvador 503 706|SX Sint Maarten 1721 -|SY Syria 963 417|SZ Eswatini 268 653
TC Turks and Caicos Islands 1649 376|TD Chad 235 622|TG Togo 228 615|TH Thailand 66 520|TJ Tajikistan 992 436|TK Tokelau 690 554|TL Timor-Leste 670 514
TM Turkmenistan 993 438|TN Tunisia 216 605|TO Tonga 676 539|TR Turkey 90 286|TT Trinidad and Tobago 1868 374|TV Tuvalu 688 553|TW Taiwan 886 466
TZ Tanzania 255 640|UA Ukraine 380 255|UG Uganda 256 641|US United States 1 310,311,312,313,314,315,316|UY Uruguay 598 748|UZ Uzbekistan 998 434
VA Vatican City 379 225|VC Saint Vincent and the Grenadines 1784 360|VE Venezuela 58 734|VG British Virgin Islands 1284 348|VI US Virgin Islands 1340 332
VN Vietnam 84 452|VU Vanuatu 678 541|WF Wallis and Futuna 681 543|WS Samoa 685 549|XK Kosovo 383 221|YE Yemen 967 421|ZA South Africa 27 655|ZM Zambia 260 645|ZW Zimbabwe 263 648
`;

/** Territories that Natural Earth draws as part of another country, or not at all: [lat, lon, km]. */
const BY_HAND = {
  GF: [4, -53, 330], GP: [15.5, -61.3, 160], RE: [-21.1, 55.5, 60], GI: [36.14, -5.35, 5], TK: [-9.2, -171.8, 90], TV: [-8, 178, 400],
};
/** Where the main land of a country is, when it also has far-away parts with codes of their own. */
const MAINLAND = { FR: ([lon, lat]) => lat > 41 && lon > -6 && lon < 10, NO: ([, lat]) => lat < 72, NL: ([, lat]) => lat > 50 };

const world = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const shapes = new Map();
for (const f of world.features) {
  const p = f.properties;
  const id = p.ISO_A2_EH !== '-99' ? p.ISO_A2_EH : { Kosovo: 'XK' }[p.NAME];
  if (!id) continue;
  const parts = f.geometry.type === 'Polygon' ? [f.geometry.coordinates] : f.geometry.coordinates;
  // Some codes are used by several shapes, for example Australia and its islands.
  shapes.set(id, [...(shapes.get(id) ?? []), ...parts.map((part) => part[0])]);
}

const rows = [];
for (const entry of LIST.trim().split(/[|\n]/)) {
  const m = /^(\w\w) (.+) ([\d,]+) ([\d,]+|-)$/.exec(entry.trim());
  if (!m) throw new Error(`cannot read "${entry}"`);
  const [, id, name, calling, mcc] = m;
  let place = BY_HAND[id];
  if (!place) {
    const rings = (shapes.get(id) ?? []).filter((ring) => ring.some(MAINLAND[id] ?? (() => true)));
    if (!rings.length) throw new Error(`no shape for ${id}`);
    const points = rings.flat().filter(MAINLAND[id] ?? (() => true));
    const [lat, lon] = middle(rings.reduce((a, b) => (Math.abs(area(a)) > Math.abs(area(b)) ? a : b)));
    place = [lat, lon, Math.max(...points.map(([x, y]) => kilometres(lat, lon, y, x)))];
  }
  rows.push(`${id}|${name}|${calling}|${mcc === '-' ? '' : mcc}|${place[0].toFixed(1)}|${place[1].toFixed(1)}|${Math.ceil(place[2] / 10) * 10}`);
}

function area(ring) {
  let sum = 0;
  for (let i = 0; i < ring.length - 1; i++) sum += ring[i][0] * ring[i + 1][1] - ring[i + 1][0] * ring[i][1];
  return sum / 2;
}

function middle(ring) {
  const a = area(ring);
  let [x, y] = [0, 0];
  for (let i = 0; i < ring.length - 1; i++) {
    const cross = ring[i][0] * ring[i + 1][1] - ring[i + 1][0] * ring[i][1];
    x += (ring[i][0] + ring[i + 1][0]) * cross;
    y += (ring[i][1] + ring[i + 1][1]) * cross;
  }
  return [y / (6 * a), x / (6 * a)];
}

writeFileSync(new URL('../src/data/countries.js', import.meta.url), `// Made by tools/build-countries.mjs. Do not edit by hand.
// id | name | calling codes | mobile country codes | latitude | longitude | radius in km
export const COUNTRIES = \`
${rows.join('\n')}
\`;
`);
console.log(`${rows.length} countries`);
