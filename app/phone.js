// The phone of the customer. Its whole point: after a takeover it shows nothing unusual.

import { phoneNumber, thousands as big } from '../src/report/view.js';
import { $, h } from './dom.js';

export class PhoneView {
  constructor(customer, place) {
    this.customer = customer;
    this.texts = h('ol', { class: 'texts', 'aria-label': 'Texts' });
    this.money = h('strong');
    this.time = h('span');
    this.bars = h('span', { class: 'bars', role: 'img', 'aria-label': 'Signal: full' }, h('i'), h('i'), h('i'), h('i'));
    this.body = h('div', { class: 'phone' },
      h('div', { class: 'status' }, this.time, h('span', null, 'Shapla Mobile'), this.bars),
      h('div', { class: 'wallet' }, h('span', null, 'Mobile wallet'), this.money),
      this.texts);
    this.real = h('dd');
    this.believed = h('dd');
    this.note = h('p', { class: 'note' });
    $('phone').replaceChildren(
      h('p', { class: 'who' }, h('strong', null, customer.name), ` ${phoneNumber(customer.msisdn)}`),
      h('dl', { class: 'where' }, h('div', null, h('dt', null, 'The phone is in'), this.real), h('div', null, h('dt', null, 'The network thinks'), this.believed)),
      this.body, this.note);
    this.reset(place);
  }

  reset(place) {
    this.real.textContent = place;
    this.believe(place, true);
    this.wallet(this.customer.money);
    this.texts.replaceChildren(h('li', { class: 'empty' }, 'No new texts'));
    this.signal(true);
    this.say('');
  }

  clock(time) {
    this.time.textContent = time;
  }

  believe(place, right) {
    this.believed.textContent = place;
    this.believed.classList.toggle('wrong', !right);
  }

  wallet(amount, taken) {
    this.money.textContent = `Tk ${big(amount)}`;
    this.money.classList.toggle('wrong', Boolean(taken));
  }

  signal(on) {
    this.bars.classList.toggle('off', !on);
    this.bars.setAttribute('aria-label', on ? 'Signal: full' : 'No connection');
  }

  text({ party, text, silent, forSim }, fake) {
    this.texts.querySelector('.empty')?.remove();
    const hidden = silent || forSim;
    this.texts.prepend(h('li', { class: hidden ? 'hidden' : fake ? 'fake' : '' },
      h('b', null, hidden ? 'Not shown to the owner' : party), hidden ? (forSim ? 'A command went to the SIM card.' : 'A silent text arrived. The phone confirmed it.') : text));
    if (!hidden) {
      this.body.classList.remove('buzz');
      this.body.getBoundingClientRect();
      this.body.classList.add('buzz');
    }
  }

  say(text) {
    this.note.textContent = text;
  }
}
