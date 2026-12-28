// Incidents for the terminal. Without colours it is plain text that also reads well in a file.

const PAINT = { critical: '1;31', high: '31', medium: '33', low: '2', stopped: '32', attack: '31', loss: '1;31', soft: '2', bold: '1' };

/** Returns paint(kind, text), which does nothing when colours are off. */
export const painter = (colour) => (kind, text) => (colour && text && PAINT[kind] ? `\x1b[${PAINT[kind]}m${text}\x1b[0m` : text);

const INDENT = '    ';
export const stampOf = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 19).replace('T', ' ');

/** Break a long line between words. The following lines start under the first one. */
export function wrap(text, width, first = '', rest = ' '.repeat(first.length)) {
  const lines = [];
  let line = first;
  let empty = true;
  for (const word of text.split(' ')) {
    if (!empty && line.length + 1 + word.length > width) {
      lines.push(line);
      line = rest;
      empty = true;
    }
    line += empty ? word : ` ${word}`;
    empty = false;
  }
  return [...lines, line].join('\n');
}

/** view: what `viewOf` made. */
export function incidentText(view, { colour = false, width = 100 } = {}) {
  const paint = painter(colour);
  const level = view.stopped ? 'stopped' : view.severity;
  const say = (text, first = INDENT) => wrap(text, width, first);
  const part = (title, lines) => (lines.length ? ['', `  ${paint('bold', title)}`, ...lines] : []);
  const from = view.attackers.slice(0, 5).map((a) => `${a.address} (${a.network}${a.country ? `, ${a.country}` : ''})`);
  if (view.attackers.length > 5) from.push(`${view.attackers.length - 5} more`);
  return [
    `${paint(level, level.toUpperCase())}  ${paint('bold', view.title)}  ${paint('soft', `#${view.id}`)}`,
    say(`${view.customer}${view.imsi && view.msisdn ? ` (IMSI ${view.imsi})` : ''}`, '  Customer  '),
    say(from.join(', '), '  From      '),
    `  When      ${stampOf(view.first)} UTC, within ${view.took}`,
    ...part('How PhreakWatch knows', view.reasons.slice(0, 6).map((reason) => say(reason))),
    ...part('What happened', [...view.steps.map((step) => stepText(step, { colour, width })), ...(view.more ? [`${INDENT}and ${view.more} more steps`] : [])]),
    ...part('What to do now', view.advice.map((advice) => say(advice))),
    '', `  ${paint('soft', view.rules.map((rule) => `${rule.id} (${rule.technique})`).join(', '))}`,
  ].join('\n');
}

export function stepText(step, { colour = false, width = 100 } = {}) {
  const paint = painter(colour);
  const start = `${INDENT}${stampOf(step.time).slice(11)}  ${step.mark.padEnd(7)}  `;
  const extra = [step.times > 1 && `${step.times} times until ${stampOf(step.until).slice(11)}`, step.packet && `packet ${step.packet}`].filter(Boolean).join(', ');
  const text = wrap(`${step.text}${extra ? ` [${extra}]` : ''}`, width, start);
  return text.replace(step.mark, paint(step.kind, step.mark)).replace(/\[[^[\]]*\]$/, (last) => paint('soft', last));
}
