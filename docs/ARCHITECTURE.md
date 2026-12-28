# How PhreakWatch is built

About 7,800 lines of plain JavaScript (ES modules), without any dependency and without a build step.
The same files run in Node and in the browser.

```mermaid
flowchart LR
    F[Capture file] --> R[capture<br/>pcap, pcapng]
    L[Live from tcpdump] --> R
    S[Simulated operator] -- real bytes --> D
    R --> D[protocol<br/>bytes to messages]
    D --> E[detect<br/>rules and memory]
    E --> I[Incidents]
    I --> O[Terminal, HTML, JSON,<br/>evidence file]
    I --> W[Website]
    E -. stop or page .-> S
```

## The path of one message

1. **[src/capture](../src/capture/capture.js)** cuts a file or a stream into packets. It never needs the
   whole file in memory.
2. **[src/protocol](../src/protocol)** turns packets into messages, one layer after the other:

   | Layer | File | What it does |
   |---|---|---|
   | IP, SCTP | `transport.js` | puts split packets together, notices repeated and missing ones |
   | M3UA, M2PA, M2UA, MTP3 | `sigtran.js` | SS7 inside IP |
   | SCCP | `sccp.js` | who sends to whom: global titles |
   | TCAP | `tcap.js` | conversations: question, answer, error |
   | MAP | `map.js` | 82 operations, from "where is this phone" to "forward my calls", 39 of them field by field |
   | Texts | `sms.js`, `text.js` | the content of a text message |
   | Diameter | `diameter.js` | the same for 4G |

3. **[src/detect](../src/detect)** looks at one message at a time and answers "allow" or "block", with the
   alarms and their reasons. `engine.js` holds the rules, `people.js` remembers each customer,
   `profile.js` knows who is who, `incidents.js` joins alarms into stories.
4. **[src/report](../src/report)** writes the story for the terminal, as HTML, or as JSON.

## Decisions that shaped it

**One description per message.** `map.js` describes each message once, as a schema. The decoder, the
encoder of the simulator, and the byte inspector on the website all use that one description. So what
the simulator writes and what the inspector shows cannot drift apart from what the detector reads.

**Odd is not broken.** The decoder reads every legal encoding, also the ones that only attackers use,
and writes a note about each odd thing. The rules decide what a note means.

**The simulator sends real bytes.** A simulated switch does not call the detector with a JavaScript
object. It builds the packet, and the packet is decoded again before anybody acts on it. A capture from
the simulator opens in Wireshark.

**Packet time only.** The engine never looks at the clock of the computer. A recording of last week
gives the same alarms as the live traffic did, and tests are exact.

**Limits everywhere.** A detector is a target too. Every table in memory has a maximum size and forgets
the oldest entries, nesting is limited, and lists inside messages are cut. A flood of junk cannot fill
the memory, and names that only strangers mention are kept apart from real customers.

**Nothing leaves the computer.** The website has no server part. A capture that you open there is read
by your browser, and a content security policy forbids the page to send it anywhere.

## The simulated operator

[src/sim](../src/sim) plays a whole mobile network in virtual time, so one day takes a few seconds.
`world.js` holds the invented operators and places, `nodes.js` the registers, switches and text centres,
`traffic.js` the daily life of the customers, `attacks.js` the attack scripts. `firewall.js` puts the
engine between the operator and the rest of the world, which is what the "Protects" switch on the
website does.

The same seed gives the same day, down to the last byte.

## Tests

```bash
npm test          # unit tests, and whole days in the simulator
npm run oracle    # value by value against Wireshark, needs tshark
node tools/evaluate.mjs   # the accuracy numbers, about two minutes
```

The tests throw broken, cut and random bytes at the decoders as well, because attackers will.
