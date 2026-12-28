# Describe your own network

A profile is a small JSON file. It tells PhreakWatch whose network it protects, which addresses belong
to it, and who the roaming partners are. Most rules come down to one question: may this sender ask
this about that customer? Without a profile, `analyze` makes a guess. That is fine for a first look,
but it cannot know your partners.

```bash
phreakwatch profile capture.pcapng > my-network.json   # a guess from your own traffic, to correct
phreakwatch profile > example.json                     # the complete example of the simulator
phreakwatch analyze capture.pcapng --profile my-network.json
```

## Example

```json
{
  "name": "Shapla Mobile",
  "country": "BD",
  "imsi": ["47099"],
  "numbers": ["88010"],
  "addresses": ["8801099"],
  "realms": ["epc.mnc099.mcc470.3gppnetwork.org"],
  "outside": { "ip": ["203.0.113."] },
  "partners": [
    {
      "name": "Ganga Cellular",
      "country": "IN",
      "imsi": ["40499"],
      "addresses": ["9100"],
      "realms": ["epc.mnc099.mcc404.3gppnetwork.org"]
    }
  ],
  "allow": [
    { "rule": "PW-102", "from": "9715", "why": "agreed with the partner, ticket 1234" }
  ]
}
```

## Fields

| Field | Needed | Meaning |
|---|---|---|
| `name` | yes | the name of your network, for the reports |
| `country` | yes | two-letter country code |
| `imsi` | yes | how the identities of your SIM cards start: country code and network code |
| `numbers` | | how the phone numbers of your customers start, with the country code |
| `addresses` | one of the two | how the addresses (global titles) of your own machines start |
| `realms` | one of the two | your own names in Diameter |
| `outside` | | the neighbours that connect you to other networks: `ip` is how their IP addresses start, `pc` lists their point codes. **Only with this can a forged sender be recognised**, because the message itself does not show where it came in |
| `partners` | | networks with a roaming agreement, each with `name`, `country`, `imsi`, `addresses` and `realms`. When the list is there, everybody else counts as a stranger |
| `places` | | networks that belong to no country, for example on ships or planes: `id`, `name`, `calling`, `mcc`, `lat`, `lon` and `radius` in kilometres |
| `allow` | | exceptions: one rule, one sender, and a reason for whoever reads this in a year |
| `homeRouting` | | `true` when you use SMS home routing. Then your answers to lookups hold a stand-in identity, and PhreakWatch does not take it for a real one |

If `addresses` overlap, the longest one wins. So a partner can have `9715` although another has `971`.

## Where to listen

Record the links between your border (STP for SS7, DEA for Diameter) and other networks, **in both
directions**. A firewall that decides about a message has to see the answers too: "the register
accepted this registration" is what turns a strange message into a stolen customer.

```bash
# On a machine that receives a copy of the traffic. This only reads.
tcpdump -i eth1 -U -w - sctp | phreakwatch watch --profile my-network.json --mask
```

`--mask` hides most digits of numbers and identities. Signalling shows who was where and when, so
treat recordings like the personal data that they are.
