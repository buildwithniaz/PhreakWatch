// "Check your own capture": reads a capture file in the browser and lists the attacks in it.

import { CaptureReader } from '../src/capture/capture.js';
import { Engine } from '../src/detect/engine.js';
import { Guess } from '../src/detect/guess.js';
import { Profile } from '../src/detect/profile.js';
import { Decoder } from '../src/protocol/message.js';
import { bySeverity, headline, remarks, thousands } from '../src/report/view.js';
import { dateOf, h } from './dom.js';
import { quiet, storyOf } from './story.js';

const SAMPLE = 'samples/one-day.pcapng.gz';
const SAMPLE_PROFILE = 'samples/shapla-mobile.json';
const SHOWN = 100;

/** Unpacks a compressed file. The first two bytes tell, because names can be wrong and some servers unpack on the way. */
async function unpacked(stream) {
  const [look, all] = stream.tee();
  const reader = look.getReader();
  const { value } = await reader.read();
  reader.cancel();
  return value?.[0] === 0x1f && value[1] === 0x8b ? all.pipeThrough(new DecompressionStream('gzip')) : all;
}

export class Checker {
  #profile;
  #source; // () => a new stream of the chosen file
  #job = 0;

  constructor(container) {
    this.input = h('input', { type: 'file', id: 'capture', accept: '.pcap,.pcapng,.cap,.gz', onchange: () => this.#pick(this.input.files[0]) });
    this.own = h('input', { type: 'file', id: 'profile', accept: '.json,application/json', onchange: () => this.#useProfile(this.own.files[0]) });
    this.result = h('div', { class: 'result', 'aria-live': 'polite' });
    this.drop = h('div', { class: 'drop' },
      h('p', null, h('label', { for: 'capture', class: 'button' }, 'Choose a capture'), this.input, h('span', { class: 'or' }, ' or drop a .pcap, .pcapng or .gz file here')),
      h('p', { class: 'small' }, 'No capture at hand? ', h('button', { type: 'button', class: 'link', onclick: () => this.#sample() }, 'Try one day of traffic with 26 attacks hidden in it')));
    container.replaceChildren(this.drop, this.result);
    this.drop.addEventListener('dragover', (event) => {
      event.preventDefault();
      this.drop.classList.add('over');
    });
    this.drop.addEventListener('dragleave', () => this.drop.classList.remove('over'));
    this.drop.addEventListener('drop', (event) => {
      event.preventDefault();
      this.drop.classList.remove('over');
      this.#pick(event.dataTransfer.files[0]);
    });
  }

  #pick(file) {
    if (!file) return;
    this.#profile = undefined;
    this.#run(file.name, async () => file.stream());
  }

  async #sample() {
    const get = async (name) => {
      const response = await fetch(name).catch(() => undefined);
      if (!response?.ok) throw new Error('The sample could not be loaded. Please try again.');
      return response;
    };
    try {
      this.#profile = await (await get(SAMPLE_PROFILE)).json();
      await this.#run(SAMPLE, async () => (await get(SAMPLE)).body);
    } catch (error) {
      this.#say(error.message, true);
    }
  }

  async #useProfile(file) {
    if (!file || !this.#source) return;
    try {
      this.#profile = JSON.parse(await file.text());
      new Profile(this.#profile); // only to see whether it is complete
    } catch (error) {
      this.#say(`This profile does not work: ${error.message}`, true);
      return;
    }
    this.#run(...this.#source);
  }

  #say(text, wrong) {
    this.result.replaceChildren(h('p', { class: wrong ? 'message wrong' : 'message' }, text));
  }

  async #run(name, open) {
    const job = ++this.#job;
    this.#source = [name, open];
    try {
      let settings = this.#profile;
      let guess;
      if (!settings) {
        // First pass: whose network is this?
        const learner = new Guess();
        await this.#read(name, open, job, 'Finding out whose network this is', (message) => learner.add(message));
        guess = learner.result;
        if (!guess) throw new Error('No SS7 or Diameter messages with full addresses were found in this file.');
        settings = guess.profile;
      }
      const engine = new Engine(new Profile(settings));
      const span = await this.#read(name, open, job, 'Checking', (message) => engine.inspect(message));
      if (job === this.#job) this.#show(engine, guess, span);
    } catch (error) {
      if (job === this.#job) this.#say(error.message, true);
    }
  }

  async #read(name, open, job, title, onMessage) {
    const stream = await unpacked(await open());
    const reader = new CaptureReader();
    const decoder = new Decoder();
    const span = { packets: 0, first: undefined, last: 0 };
    let pause = performance.now() + 30;
    for (const source = stream.getReader(); ;) {
      const { done, value } = await source.read(); // eslint-disable-line no-await-in-loop
      if (done) break;
      for (const packet of reader.push(value)) {
        span.packets++;
        span.first ??= packet.time;
        span.last = Math.max(span.last, packet.time);
        decoder.read(packet).forEach(onMessage);
        if (performance.now() < pause) continue;
        this.#say(`${title}: ${thousands(span.packets)} packets …`);
        await new Promise((resume) => { setTimeout(resume); }); // eslint-disable-line no-await-in-loop
        if (job !== this.#job) throw new Error('Stopped, because another file was chosen.');
        pause = performance.now() + 30;
      }
    }
    reader.end();
    return span;
  }

  #show(engine, guess, span) {
    const incidents = engine.incidents.all.filter((i) => i.severity !== 'low').sort(bySeverity);
    const { messages } = engine.stats;
    const about = h('p', { class: 'small' },
      guess ? `Home network, guessed from the traffic: ${guess.profile.name.replace(/^The/, 'the')}, addresses ${[...guess.profile.addresses, ...guess.profile.realms].join(', ') || 'unknown'}.${guess.sure ? '' : ' This guess is uncertain.'} ` : `Home network: ${this.#profile.name}. `,
      h('label', { for: 'profile', class: 'link' }, 'Use your own profile'), this.own, ` ${remarks(engine.stats)}`);
    this.result.replaceChildren(h('div', null,
      incidents.length ? h('p', { class: 'message' }, headline(incidents, { ...span, messages })) : quiet('Nothing suspicious found', headline(incidents, { ...span, messages })),
      about,
      h('div', { class: 'incidents' }, incidents.slice(0, SHOWN).map((incident) => {
        const box = h('details', null, h('summary', null, h('span', { class: `level ${incident.severity}` }, incident.severity), ` ${incident.title} `, h('small', null, dateOf(incident.first))));
        // Long lists open faster when each story is only built on demand.
        box.addEventListener('toggle', () => box.append(storyOf(incident, { time: dateOf })), { once: true });
        return box;
      })),
      incidents.length > SHOWN && h('p', { class: 'small' }, `The first ${SHOWN} are shown. The command line version lists all of them.`)));
  }
}
