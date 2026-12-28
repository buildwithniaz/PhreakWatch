# What PhreakWatch detects

<!-- Made by tools/build-docs.mjs from src/detect/rules.js. Change the rules there. -->

23 rules in 6 groups. The first three groups follow the filter categories of the GSMA, the
organisation of the mobile phone companies (documents FS.11 for SS7 and FS.19 for Diameter). The
technique is the matching entry in [MoTIF](https://misp-galaxy.org/gsma-motif/), the GSMA's list of
attack techniques. The severity is the usual one: a rule can go up or down with the evidence.

| Rule | Detection | Severity | Technique |
|---|---|---|---|
| [PW-101](#pw-101) | Location asked at the register | high | MOT5012.501 |
| [PW-102](#pw-102) | Identity or route asked at the register | high | MOT5019.302 |
| [PW-103](#pw-103) | Internal operation from outside | high | MOT3003.301 |
| [PW-201](#pw-201) | Phone located by the wrong network | high | MOT5012.501 |
| [PW-202](#pw-202) | Customer profile changed by the wrong network | high | MOT1565.001 |
| [PW-203](#pw-203) | Customer cut off by the wrong network | high | MOT1565.001 |
| [PW-204](#pw-204) | Home-only request from the wrong network | high | MOT3003.301 |
| [PW-301](#pw-301) | Impossible journey | critical | MOT1557 |
| [PW-302](#pw-302) | Registration without an agreement | critical | MOT1199.301 |
| [PW-303](#pw-303) | Suspicious registration | high | MOT1557 |
| [PW-304](#pw-304) | Radio keys collected | medium | MOT3004.301 |
| [PW-305](#pw-305) | Customer action from the wrong place | high | MOT1036 |
| [PW-401](#pw-401) | Phone numbers looked up in bulk | high | MOT5019.302 |
| [PW-402](#pw-402) | Text injected from outside | high | MOT1036 |
| [PW-403](#pw-403) | Silent text | high | MOT5019.301 |
| [PW-404](#pw-404) | Hidden command for the SIM card | critical | MOT3003.301 |
| [PW-501](#pw-501) | Our own address used from outside | critical | MOT1036.301 |
| [PW-502](#pw-502) | Field written so that filters miss it | critical | MOT3005.301 |
| [PW-503](#pw-503) | Several questions in one message | high | MOT3005 |
| [PW-504](#pw-504) | Operation in the wrong place | high | MOT3005 |
| [PW-505](#pw-505) | Message that cannot be read properly | medium | MOT3005 |
| [PW-601](#pw-601) | Address scan | medium | MOT1046.301 |
| [PW-602](#pw-602) | One customer attacked from several networks | critical | MOT3005 |

- [How a registration abroad is judged](#how-a-registration-abroad-is-judged)
- [Recordings with holes](#recordings-with-holes)
- [Exceptions](#exceptions)
- [Adding a rule](#adding-a-rule)

## Never valid from outside

Some questions exist only for machines inside one network. From another network they are always wrong, whoever asks.

### PW-101

**Location asked at the register** (high, MOT5012.501)

Another network asked our customer register directly where a phone is. This question exists for use inside one network. One answer gives away the cell the phone is in.

What to do: Block operations 71, 83 and 85 from other networks at the border.

### PW-102

**Identity or route asked at the register** (high, MOT5019.302)

Another network asked our register for the secret identity of a customer, or how to route a call to them. With the identity (IMSI) and the serving switch, an attacker has everything needed for the next step.

What to do: Block operations 22, 24, 58 and 62 from other networks. Calls from abroad arrive at your gateway switch, so nobody outside needs them.

### PW-103

**Internal operation from outside** (high, MOT3003.301)

Another network used an operation that has no meaning between networks. Such operations change or read internal data. Real partners never send them.

What to do: Block every operation on the "never valid from outside" list at the border.

## Only for the home network of the customer

These are fine when the home network of a customer asks them. So the sender is compared with the network code in the SIM identity.

### PW-201

**Phone located by the wrong network** (high, MOT5012.501)

A network that is not the home of the customer asked a switch where the phone is. Only the home network may ask this. It is the most common way to follow somebody around the world.

What to do: At the border, compare the sender with the home network in the IMSI. For your own customers, block it always.

### PW-202

**Customer profile changed by the wrong network** (high, MOT1565.001)

A network that is not the home of the customer tried to change the service profile in a switch. A changed profile can send every call through the attacker first, or take services away.

What to do: Block operations 7 and 8 for your own customers from outside. Restore the profile from your register.

### PW-203

**Customer cut off by the wrong network** (high, MOT1565.001)

A network that is not the home of the customer told a switch that the customer has left. The phone cannot be reached until it registers again. Attackers also do this before a takeover.

What to do: Block operation 3 for your own customers from outside. Ask the phone to register again.

### PW-204

**Home-only request from the wrong network** (high, MOT3003.301)

A network that is not the home of the customer used an operation that only the home network may use. It can show fake menus on the phone, start a trace or make switches drop their customer data.

What to do: Compare the sender with the home network in the IMSI and block what does not match.

## Only for the network the customer is visiting

These are fine when the customer is really there. So PhreakWatch has to remember where every phone was last seen.

### PW-301

**Impossible journey** (critical, MOT1557)

A network abroad says that the phone just arrived there, but nobody can travel that fast. Whoever holds the registration receives the calls and texts of the customer, bank codes included.

What to do: Reject the registration and page the phone at its last known switch. Warn banks before they send codes.

### PW-302

**Registration without an agreement** (critical, MOT1199.301)

A network without a roaming agreement tried to register a customer or asked for their keys. Without an agreement no customer can be there, so there is no harmless explanation.

What to do: Refuse registrations and key requests from all networks you have no agreement with.

### PW-303

**Suspicious registration** (high, MOT1557)

A registration abroad that is possible, but several things about it do not add up. Careful attackers pick a nearby country, so that the travel time looks right.

What to do: Page the phone at its last known switch before you accept. If it answers there, the registration is false.

### PW-304

**Radio keys collected** (medium, MOT3004.301)

A network asked for the keys of a customer who never arrived there. Fresh keys let a fake mast look real to the phone, and help to listen to its calls.

What to do: Limit key requests to networks where the customer registers. Treat unused keys as stolen.

### PW-305

**Customer action from the wrong place** (high, MOT1036)

A network sent something in the name of a customer who is not there. This is how attackers dial wallet codes, forward calls or send texts as somebody else.

What to do: Accept such requests only from the network where the customer is registered right now.

## Text messages

What a text looks like, and whether the sender did what every real text centre does before.

### PW-401

**Phone numbers looked up in bulk** (high, MOT5019.302)

One sender asked for the route to many numbers and never sent the texts that should follow. This is how lists of active customers and their identities are made.

What to do: Turn on SMS home routing, which answers with a stand-in identity. Block the sender.

### PW-402

**Text injected from outside** (high, MOT1036)

A text was sent straight to a phone by somebody who never asked where the phone is. It passes by every spam filter and can show any sender name, for example a bank.

What to do: Turn on SMS home routing and accept incoming texts only through it.

### PW-403

**Silent text** (high, MOT5019.301)

A text that the phone confirms but never shows to its owner. It proves that the phone is on and makes it send a radio signal that can be tracked.

What to do: Drop texts with protocol id 64, or with a coding from 192 to 199, unless they come from the home network.

### PW-404

**Hidden command for the SIM card** (critical, MOT3003.301)

A text from outside that is handed to the SIM card instead of the person. Old SIM card software can be told to report its location or open a web page this way (Simjacker).

What to do: Drop SIM card texts that do not come from the home network. Update old SIM card software.

## Disguise

Messages that are legal, but written in a way that normal equipment never uses.

### PW-501

**Our own address used from outside** (critical, MOT1036.301)

A message arrived from another network but shows one of our own machines as sender. The sender address is forged, so that our network trusts the message.

What to do: Drop messages from outside that carry your own addresses. No roaming partner needs them.

### PW-502

**Field written so that filters miss it** (critical, MOT3005.301)

A field, or the type of a text, was written in an odd way that normal equipment never uses. Many firewalls do not recognise the odd form and let the message pass unchecked.

What to do: Block it. Test whether your firewall and your switches read odd tags the same way.

### PW-503

**Several questions in one message** (high, MOT3005)

One message held several different operations. A simple filter checks only the first one. The second one does the damage.

What to do: Check every operation in a message, not only the first.

### PW-504

**Operation in the wrong place** (high, MOT3005)

The operation does not belong to the service that was opened, or its number was written in an unusual form. Lists of blocked operations can be avoided this way, while some equipment still understands it.

What to do: Allow only the combinations of service and operation that the standard describes.

### PW-505

**Message that cannot be read properly** (medium, MOT3005)

A message was broken, or something was missing that must be there. It may be a fault, but attackers also send broken messages to find out what gets through.

What to do: Block messages whose customer identity cannot be read. Tell the partner if it keeps happening.

## Patterns over time

Harmless one by one, but not together.

### PW-601

**Address scan** (medium, MOT1046.301)

One sender knocked on many of our addresses that do not exist. Attackers do this to find out which machines there are.

What to do: Block the sender and answer nothing for addresses that are not in use.

### PW-602

**One customer attacked from several networks** (critical, MOT3005)

The same customer was attacked from several addresses that seem unrelated. Tracking companies rent addresses in many countries and switch between them to stay unnoticed.

What to do: Protect this customer first. Look for the same pattern of addresses against others.

## How a registration abroad is judged

A registration abroad is the most important message of all, because it is normal when somebody
travels and very bad when nobody does. PhreakWatch adds up points:

| What is odd | Points |
|---|---|
| Nobody can travel that fast (faster than 1,000 km/h, measured between the borders of the two countries) | 100 |
| There is no roaming agreement with that network | 100 |
| It names a switch that belongs to somebody else | 60 |
| The same network asked for the route to this customer before, and never sent a text | 40 |
| It never asked for the keys that a real switch needs | 30 |
| None of our customers has ever registered at that network | 20 |
| The switch has never been seen before | 15 |

40 points raise an alarm, 60 points block the message. With fewer points a firewall can ask the
phone itself: `inspect()` then returns `check`, and the simulator pages the phone at its last switch
before it lets the message pass. If the phone answers there, the registration is false (PW-303).
The same happens with a request for keys (PW-304), and when the first message about a customer is an
action from abroad (PW-305).

Without paging, a false registration still shows itself later: when the phone is back at home faster
than anybody can travel, it was never away (PW-301).

## Recordings with holes

Many rules draw a conclusion from silence: "it never asked", "nobody answered". That is dangerous when
the recording is not complete. So PhreakWatch counts what is missing:

- **Lost packets.** SCTP numbers its packets. When numbers are missing, conclusions from silence become
  notes of level low, which are hidden unless you ask for them with `--min low`.
- **Only one direction.** When nothing from our own network can be heard for an hour, the rules that
  need an answer keep quiet, and the report says that the recording holds only one side.
- **Copies.** A tap often sees the same message twice. Copies are counted once.
- **The beginning.** "Never seen before" means nothing in the first six hours of a recording.

## Exceptions

Some partners really do send odd things. The profile can switch off one rule for one sender:

```json
"allow": [{ "rule": "PW-102", "from": "9715", "why": "agreed with the partner, ticket 1234" }]
```

`from` is how the address of the sender starts. See [PROFILE.md](PROFILE.md).

## Adding a rule

1. Describe it in [src/detect/rules.js](../src/detect/rules.js).
2. Raise it with `#alert` in [src/detect/engine.js](../src/detect/engine.js).
3. Add an attack for it to [src/sim/attacks.js](../src/sim/attacks.js), and describe it in
   [ATTACKS.md](ATTACKS.md).
4. Run `node tools/build-docs.mjs` and `npm test`. The tests play a whole day and fail when the attack
   is not caught, or when anything else raises an alarm.
