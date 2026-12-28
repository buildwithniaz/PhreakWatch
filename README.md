![PhreakWatch: attack a phone network, watch it get caught](docs/images/thumbnail.jpg)

# PhreakWatch

[![tests](https://github.com/buildwithniaz/PhreakWatch/actions/workflows/tests.yml/badge.svg)](https://github.com/buildwithniaz/PhreakWatch/actions/workflows/tests.yml)
![Node 20+](https://img.shields.io/badge/node-20%2B-3c873a)
![No dependencies](https://img.shields.io/badge/dependencies-none-2ea44f)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**PhreakWatch catches attacks on mobile phone networks: the kind that turns a phone number into a
place on the map, or sends your bank code to a criminal.** It is an intrusion detection system for SS7
and Diameter, the languages that phone companies speak with each other. A complete simulated operator
is included, so you can try the attacks without touching a real network.

### [Attack a phone network in your browser →](https://buildwithniaz.github.io/PhreakWatch/)

![A bank code is stolen from a simulated phone network, then PhreakWatch stops the same attack](docs/images/demo.gif)

- **It knows the story, not only the message.** Most attacks use normal messages at the wrong moment.
  PhreakWatch remembers where every phone is, so it sees that nobody can be in Dhaka and one hour later
  in Atlantis.
- **26 attacks to play with,** from "find a phone" to the trick that surveillance companies have used
  since 2024 to get past firewalls. Watch what the attacker sees, what the victim sees, and what
  PhreakWatch says.
- **23 rules in plain words.** Every alarm says what happened, how PhreakWatch knows, what was lost, and
  what to do. The rules follow the filter categories of the GSMA and its MoTIF technique list.
- **It reads real captures** (pcap and pcapng, also live from tcpdump), and its decoders are checked
  value by value against Wireshark.
- **No dependencies.** Plain JavaScript that runs in Node and in the browser. Nothing is uploaded.

## Why it matters

Phone networks were built to trust each other. A message from another network does not prove who sent
it, and access can be rented. With it, criminals have
[emptied bank accounts in Germany](https://www.bankinfosecurity.com/bank-account-hackers-used-ss7-to-intercept-security-codes-a-9893),
and surveillance companies
[follow people around the world](https://citizenlab.ca/2023/10/finding-you-teleco-vulnerabilities-for-location-disclosure/).

In a [survey published by the ITU](https://www.itu.int/en/ITU-T/extcoop/figisymposium/Documents/ITU_SIT_WG_Technical%20report%20on%20the%20SS7%20vulnerabilities%20and%20their%20impact%20on%20DFS%20transactions_f.pdf),
more than 70% of the telecom regulators and operators had no idea whether their networks were under
attack. That is the gap this project is about: **you cannot stop what you do not see.**

## Try it in 30 seconds

The [website](https://buildwithniaz.github.io/PhreakWatch/) needs nothing. On your own computer you need
[Node](https://nodejs.org) 20 or newer, and there is nothing to install after that:

```bash
git clone https://github.com/buildwithniaz/PhreakWatch
cd PhreakWatch
node bin/phreakwatch.js analyze samples/one-day.pcapng.gz --profile samples/shapla-mobile.json
```

The sample is one day of a simulated operator with 26 attacks hidden in it. This is one of them:

```text
CRITICAL  Text messages stolen  #18
  Customer  +880 1062 276705 (IMSI 470991250175969)
  From      99000051001 (Atlantis Telecom, X1)
  When      2026-12-20 11:58:58 UTC, within 14 minutes

  How PhreakWatch knows
    The phone was in Bangladesh 66 minutes ago. Atlantis is at least 10,728 km away.
    None of our customers has ever registered at Atlantis Telecom before.

  What happened
    11:58:58  Earlier  Asked which switch serves the customer [packet 10778]
    11:59:13  Attack   Asked for radio keys [packet 10784]
    11:59:13  Damage   1 set of radio keys was given away.
    11:59:13  Attack   Registered the phone at +99000051001 [packet 10786]
    11:59:14  Damage   Our register accepted the false registration.
    11:59:49  Damage   A text from MyBank (42 letters) was delivered to 99000051001.
    12:12:39           The real phone registered with us again after 13 minutes.

  What to do now
    Reject the registration and page the phone at its last known switch. Warn banks before they send
    codes.

  PW-301 (MOT1557)
```

Add `--html report.html` for a report that you can send to somebody:

![Top of the HTML report: 26 incidents in 13,088 messages, and a list that links to the story of each one](docs/images/report.jpg)

## What simple filters miss

<!-- short -->
The same 312 attacks, hidden in 418,496 messages of a simulated operator, against three defences:

| Defence | Attacks caught |
|---|---|
| A list of forbidden operations | 11.5% |
| The list, and a check of the sender's home network | 38.5% |
| **PhreakWatch** | **100%** |

In another 1,373,644 messages without any attack, PhreakWatch raised no false alarms.
<!-- end -->

The attacks and the rules come from the same project, so a real network will be harder. The full test,
and what it does not prove, is in [docs/ACCURACY.md](docs/ACCURACY.md).

## Use it on your own traffic

Only record networks that you own or are allowed to test.

```bash
# What is in this capture? PhreakWatch finds out by itself whose network it is
node bin/phreakwatch.js analyze capture.pcapng

# Better: describe your network once, starting from a guess
node bin/phreakwatch.js profile capture.pcapng > my-network.json
node bin/phreakwatch.js analyze capture.pcapng --profile my-network.json --html report.html

# Live
tcpdump -i eth1 -U -w - sctp | node bin/phreakwatch.js watch --profile my-network.json
```

| Command | What it does |
| --- | --- |
| `demo` | the website, on your own computer |
| `analyze`, `watch` | find attacks in a file, or live |
| `explain capture.pcapng 1234` | show one packet, field by field, with everything odd about it |
| `simulate day.pcapng` | make a capture with attacks in it, and a list of the right answers |
| `profile` | print a description of a network to start from |
| `rules`, `bench` | list the rules, measure the speed |

`--json` prints one incident per line for other tools, `--evidence` writes the packets of each incident
with comments for Wireshark, and `--mask` hides customer numbers. The exit code is 1 when something
serious was found, so it works in scripts.

## How it works

```mermaid
flowchart LR
    F[Capture or live link] --> D[Decoders<br/>SCTP, M3UA, SCCP,<br/>TCAP, MAP, Diameter]
    S[Simulated operator] -- real packets --> D
    D --> E[Engine<br/>23 rules]
    M[(Memory<br/>where is every phone?)] <--> E
    E --> I[Incidents<br/>one story per attack]
    I --> O[Terminal, HTML, JSON]
    I --> W[Website]
```

- [The attacks](docs/ATTACKS.md): how each one works, and which ones happened for real
- [The rules](docs/DETECTIONS.md): what each one means, and what to do
- [Describe your network](docs/PROFILE.md): the profile file, and where to record
- [How it is built](docs/ARCHITECTURE.md): the code, and the decisions behind it

## Tested

- **Against Wireshark:** a recording of normal traffic and all 26 attacks is decoded by both programs,
  and 28 fields are compared value by value. This runs on GitHub for every change.
- **Against itself:** whole days in the simulator, with and without attacks. Any missed attack and any
  false alarm fails the test.
- **Against public captures** from the Wireshark project: 985 messages with 119 different operations
  are read without errors. Public captures of real attacks were not available, so the rules are tested
  on simulated traffic only.
- **Against junk:** broken, cut and random packets must never stop it.

## Limits

- It was tested on simulated traffic and public samples, **not in a live network**. Expect surprises, and
  begin by only watching.
- It is not a firewall. The simulator shows what blocking would do.
- It does not read 5G signalling (HTTP/2) or data tunnels (GTP) yet, and it cannot see fake masts or SIM
  swaps.

## Is this safe to share?

Yes. The simulator has no way to send anything into a phone network, and everything it shows has been
published before. All operators, people, numbers and network codes in it are invented. The attackers sit
in countries that do not exist. PhreakWatch is an independent project and not connected with any
operator.

## Thanks

[P1 Security's SigFW](https://github.com/P1sec/SigFW) for an open list of what to filter, the
[Wireshark](https://www.wireshark.org) project for the best decoders there are, Tobias Engel, Karsten Nohl,
Kirill Puzankov, Enea and Citizen Lab for publishing what they found. The map is made from
[Natural Earth](https://www.naturalearthdata.com), and the typeface is
[Bricolage Grotesque](https://github.com/ateliertriay/bricolage).

## License

MIT, see [LICENSE](LICENSE).
