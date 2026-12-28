// A report in one file that opens in any browser. It has no scripts and loads nothing.

import { list, plural } from './view.js';
import { stampOf } from './text.js';

const esc = (text) => String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const STYLE = `
:root{color-scheme:light dark;--page:#fff;--ink:#17150f;--soft:#5f5a4c;--rule:#d9d5c9;--red:#c61d0d;--green:#0a6b36}
@media(prefers-color-scheme:dark){:root{--page:#1b1a18;--ink:#f3efe4;--soft:#b3ac9b;--rule:#403d36;--red:#ff7a66;--green:#62c98c}}
*{box-sizing:border-box}
body{margin:0 auto;max-width:860px;padding:32px 20px 64px;background:var(--page);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
header{background:#ffd21e;color:#17150f;padding:22px 60px 20px 24px;border-radius:12px;clip-path:polygon(0 0,calc(100% - 44px) 0,100% 44px,100% 100%,0 100%)}
h1{font-size:28px;line-height:1.15;margin:0 0 6px;letter-spacing:-.02em}
header p{margin:0}
article{border-top:1px solid var(--rule);padding:26px 0 12px;margin-top:26px;break-inside:avoid}
h2{font-size:24px;line-height:1.2;margin:2px 0 6px;letter-spacing:-.01em}
h3{font-size:16px;margin:18px 0 4px}
.level{font-weight:700;color:var(--red);margin:0}
.low,.medium{color:var(--ink)}
.is-stopped{color:var(--green)}
.soft,small{color:var(--soft)}
p{margin:0 0 4px}
ul{margin:0;padding-left:20px}
table{border-collapse:collapse;width:100%}
td{border-top:1px solid var(--rule);padding:5px 14px 5px 0;vertical-align:top}
td:first-child{white-space:nowrap;color:var(--soft);font-variant-numeric:tabular-nums}
td:last-child{padding-right:0;white-space:nowrap;text-align:right;color:var(--soft);font-size:14px}
.attack b,.loss b{color:var(--red)}
.stopped b{color:var(--green)}
nav table{margin-top:18px}
nav td:last-child{font-size:16px}
a{color:inherit}
@media(max-width:560px){td:last-child{display:none}}
`;

export function htmlReport(views, { source, summary, network }) {
  const contents = views.map((view) => `<tr><td>${stampOf(view.first)}</td><td><a href="#i${view.id}">${esc(view.title)}</a></td><td>${view.stopped ? 'Stopped' : name(view.severity)}</td></tr>`);
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>PhreakWatch report: ${esc(source)}</title><style>${STYLE}</style></head><body>
<header><h1>${esc(summary)}</h1><p>${esc(source)}. ${esc(network)}</p></header>
${views.length ? `<nav><table>${contents.join('')}</table></nav>` : ''}
${views.map(article).join('\n')}
</body></html>
`;
}

const name = (severity) => severity[0].toUpperCase() + severity.slice(1);
const items = (title, texts) => (texts.length ? `<h3>${title}</h3><ul>${texts.map((text) => `<li>${esc(text)}</li>`).join('')}</ul>` : '');

function article(view) {
  const from = list(view.attackers.map((a) => `${a.address} (${a.network}${a.country ? `, ${a.country}` : ''})`), 5);
  return `<article id="i${view.id}">
<p class="level ${view.stopped ? 'is-stopped' : view.severity}">${view.stopped ? 'Stopped' : name(view.severity)}</p>
<h2>${esc(view.title)}</h2>
<p>${esc(view.customer)}${view.imsi && view.msisdn ? ` <span class="soft">(IMSI ${esc(view.imsi)})</span>` : ''}</p>
<p class="soft">From ${esc(from)}</p>
<p class="soft">${stampOf(view.first)} UTC, within ${view.took}</p>
${items('How PhreakWatch knows', view.reasons)}
<h3>What happened</h3>
<table>${view.steps.map((step) => `<tr class="${step.kind}"><td>${stampOf(step.time).slice(11)}</td><td>${step.mark ? `<b>${step.mark}</b> ` : ''}${esc(step.text)}${step.times > 1 ? ` (${step.times} times until ${stampOf(step.until).slice(11)})` : ''}</td><td>${step.packet ? `packet ${step.packet}` : ''}</td></tr>`).join('')}</table>
${view.more ? `<p class="soft">and ${plural(view.more, 'more step', 'more steps')}</p>` : ''}
${items('What to do now', view.advice)}
<p class="soft"><small>${view.rules.map((rule) => `${rule.id} ${esc(rule.title)} (${rule.technique})`).join('; ')}</small></p>
</article>`;
}
