// Puts the detector between the simulated operator and the rest of the world. In "watch" mode it
// only looks. In "protect" mode it stops what it is sure about, and pages the phone when it is not.

import { SSN } from '../protocol/sccp.js';
import { Node } from './node.js';

export class Firewall {
  constructor(world, engine) {
    this.home = world.home;
    this.engine = engine;
    this.net = world.net;
    this.pager = world.net.add(new Node({
      name: 'PhreakWatch', gt: `${world.home.operator.gt}000020`, ssn: SSN.hlr, home: true, ip: [198, 51, 100, 20], pc: 0x0c14, ni: 2,
    }));
    this.onResult = undefined; // called with (result, message) for every message
    world.net.guard = (message) => this.#look(message);
  }

  #look(message) {
    const result = this.engine.inspect(message);
    this.onResult?.(result, message);
    if (!this.engine.enforce) return true;
    if (result.verdict === 'block') return false;
    return result.check ? this.#page(message, result.check) : true;
  }

  /** Hold a message from abroad for a moment and page the phone: is it still here? */
  * #page(message, { at, imsi, ask }) {
    const wanted = { locationInformation: true, subscriberState: true, currentLocation: true };
    const { register, switches } = this.home;
    const options = { label: message.label };
    // Our register knows the switch when we have not seen the phone yet.
    const reply = yield at ? this.pager.ask({ gt: at, ssn: SSN.vlr }, 70, { imsi, wanted }, options)
      : this.pager.ask({ gt: register.gt, ssn: SSN.hlr }, 71, { subscriber: { imsi }, wanted, gsmSCF: `+${this.pager.gt}` }, options);
    const location = reply.data?.subscriberInfo?.location;
    const place = switches.find((node) => location?.vlrNumber === `+${node.gt}`);
    if (!location?.justPaged || !place) return true;
    const result = this.engine.confirm(message, { imsi, ask, at: place.gt });
    this.onResult?.(result, message);
    return false;
  }
}
