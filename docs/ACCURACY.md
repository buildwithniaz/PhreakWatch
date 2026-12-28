# How accurate is PhreakWatch?

These numbers come from simulated traffic. This page shows how they were measured, and what they
do not prove. `node tools/evaluate.mjs` measures everything again and writes the numbers below.

## The test

<!-- facts -->
12 runs of 36 hours with all 26 attacks each: 312 attacks hidden in 418,496 messages. 12 other runs of 5 days had no attacks at all: 0 false alarms in 1,373,644 messages.
<!-- end -->

The traffic comes from the simulator: an invented operator with 300 customers and eight partners
abroad. People move around, call, text, check their balance, cross land borders and fly. Much of
it looks a bit like an attack, on purpose: phones that are switched off, so that a lookup is never
followed by a text, a company that sends login codes to many customers from one address, and a
customer register that restarts, so that every switch registers everybody again. The attacks are
hidden in between, at random times and against random customers.

The random numbers of this test were not used while the rules were written. An attack counts as
caught when at least one alarm of level medium or higher points at one of its own packets. Every
alarm about any other packet counts as false.

<!-- summary -->
| Defence | Attacks caught | Rate | False alarms |
|---|---|---|---|
| Operation list | 36 of 312 | 11.5% | 0 |
| Operation list and home network check | 120 of 312 | 38.5% | 0 |
| **PhreakWatch** | 312 of 312 | 100% | 0 |
| PhreakWatch, profile guessed from the traffic | 312 of 312 | 100% | 0 |
| PhreakWatch, 1% of all packets lost | 310 of 312 | 99.4% | 0 |
| PhreakWatch, only incoming packets recorded | 209 of 312 | 67% | 5 |
<!-- end -->

- **Operation list** blocks what should never come from another network, like the first category of
  the GSMA guide FS.11. The list is the default of the open source firewall
  [SigFW](https://github.com/P1sec/SigFW).
- **Home network check** also compares the sender with the home network of the customer, like the
  second category. Both filters are in [tools/filters.mjs](../tools/filters.mjs). They look at the
  first operation of a message, and let pass what they cannot read.
- **Profile guessed** is what `phreakwatch analyze` does without `--profile`: it finds out by
  itself whose network it is looking at.
- **1% lost** drops packets at random, as an overloaded recorder does.
- **Only incoming** is a recording of one direction, as if the second cable had been forgotten.

## Each attack

<!-- goals -->
Without protection, all 312 attacks reached their goal. In protect mode 288 of 288 were stopped before that, and the 24 bulk lookups and scans were cut short. No harmless message was stopped.
<!-- end -->

<!-- attacks -->
| Attack | Operation list | List and home check | PhreakWatch | Stopped in protect mode |
|---|---|---|---|---|
| `find-phone` Find a phone | – | all | all | all |
| `steal-code` Steal a bank code | – | – | all | all |
| `steal-code-slowly` Steal a bank code, carefully | – | – | all | all |
| `redirect-calls` Listen to calls | – | all | all | all |
| `forward-calls` Divert incoming calls | – | – | all | all |
| `empty-wallet` Empty the mobile wallet | – | – | all | all |
| `cut-off` Cut a phone off | – | all | all | all |
| `cut-off-at-home` Cut a phone off at the register | – | – | all | all |
| `remove-services` Take services away | – | all | all | all |
| `steal-keys` Steal radio keys | – | – | all | all |
| `ask-register` Ask the register directly | all | all | all | all |
| `ask-identity` Ask for the SIM identity | all | all | all | all |
| `ask-call-route` Ask how to call somebody | all | all | all | all |
| `hidden-field` Hide from the firewall | – | – | all | all |
| `double-question` Hide behind a harmless question | – | – | all | all |
| `odd-code` Use an odd operation code | – | – | all | all |
| `borrowed-name` Use the operator's own name | – | – | all | all |
| `follow` Follow somebody all day | – | all | all | all |
| `harvest` Collect numbers in bulk | – | – | all | cut short: 4.0 of 20 customers found |
| `scan` Map the network | – | – | all | cut short: 1.7 of 8 machines found |
| `fake-text` Send a fake bank text | – | – | all | all |
| `silent-text` Ping a phone silently | – | – | all | all |
| `sim-command` Talk to the SIM card | – | – | all | all |
| `4g-find-phone` Find a phone over 4G | – | all | all | all |
| `4g-cut-off` Cut a phone off over 4G | – | all | all | all |
| `4g-hijack` Take over a 4G registration | – | – | all | all |
<!-- end -->

What each attack does is described in [ATTACKS.md](ATTACKS.md).

## What these numbers do not show

- **The same person wrote the attacks and the rules.** A real network will bring surprises. Begin
  with recordings, read the alarms, and only then think about blocking.
- **The two filters are simple.** Commercial signalling firewalls do more than that.
- **What is not in the recording cannot be found.** That is why a few attacks are missed when
  packets are lost, and about a third when only one direction is recorded. False alarms are possible
  then too: when a false registration was believed, the real one looks wrong afterwards.
- **A phone that is switched off cannot be paged.** An attacker who is careful and picks that
  moment can get through, even in protect mode.
- **Customers who travel depend on the network they visit.** Questions about them can go straight
  to a switch abroad. Their home network never sees those.
- **Bulk lookups and scans are cut short, not prevented.** The first few questions look normal.
- **Blocking works inside the simulator only.** PhreakWatch reads traffic. It is not a firewall
  that you can put into a real link.
- **Not covered:** 5G signalling between networks, data tunnels (GTP), calls with a forged number,
  fake masts, and SIM swaps in a shop.

## Does it read packets correctly?

PhreakWatch has its own decoders, so they are checked against Wireshark. The test makes a recording of
normal traffic and all 26 attacks, reads it with both programs, and compares 28 fields value by value.
It runs again for every change on GitHub.

Last result: 241,340 values from 23,030 packets, no difference, with Wireshark 4.2 and with 4.6.

```bash
npm run oracle   # needs tshark, the command line version of Wireshark
```

## How fast is it?

`phreakwatch bench` measures it on your computer. On a small laptop from 2019 (Intel Core
i5-8365U) one processor core reads and judges 50,000 to 75,000 packets per second, depending on how
warm the laptop is.
