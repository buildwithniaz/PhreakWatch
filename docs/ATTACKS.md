# The attacks

The simulator plays 26 attacks. Each one is a script of real messages, and each one follows an
attack that researchers have described or that criminals have used. This page explains them in plain
words. You can watch all of them on [the website](https://buildwithniaz.github.io/PhreakWatch/).

Everything happens inside the simulator. It cannot send anything into a real phone network.

- [Why this is possible](#why-this-is-possible)
- [It happened for real](#it-happened-for-real)
- [Find and follow](#find-and-follow)
- [Steal texts, calls and money](#steal-texts-calls-and-money)
- [Cut a phone off](#cut-a-phone-off)
- [Get past the firewall](#get-past-the-firewall)
- [Collect and map](#collect-and-map)

## Why this is possible

Phone networks talk to each other all day. When you land in another country, the network there asks
your home network who you are. When somebody texts you, their network asks yours where to send the
text. The language for this is called **SS7** (for 2G and 3G) or **Diameter** (for 4G). It was made
when only a few big phone companies were connected, and they trusted each other. So a message does
not prove who sent it, and most networks simply answer.

Today very many companies are connected, and some of them rent their access to others. Whoever has
access can ask.

Words used on this page:

| Here | In the standards | What it does |
|---|---|---|
| register | HLR (2G, 3G), HSS (4G) | knows all customers of one network, and which switch serves each phone |
| switch | MSC and VLR, MME (4G) | serves all phones in one area |
| text centre | SMSC | stores texts and passes them on |
| address | global title (GT) | the worldwide number of a machine |
| SIM identity | IMSI | the secret name of a customer inside the networks |
| keys | authentication vectors | let a switch and a phone prove to each other that they are real |

One stolen bank code, message by message:

```mermaid
sequenceDiagram
    participant A as Attacker (rented address)
    participant R as Register at home
    participant T as Text centre
    A->>R: Where do I send a text for this number? (SRI-SM)
    R-->>A: SIM identity and serving switch
    A->>R: This phone has just arrived here (updateLocation)
    Note over R: PW-301: 20 minutes ago the phone was in Dhaka
    R-->>A: Accepted
    T->>R: The bank has a code. Where is the phone?
    R-->>T: At the attacker
    T->>A: "493817 is your login code"
```

## It happened for real

| Year | What happened |
|---|---|
| 2014 | Two researchers show in Hamburg how to locate phones and redirect calls with SS7. ([Threatpost](https://threatpost.com/cellular-privacy-ss7-security-shattered-at-31c3/110135)) |
| 2016 | Hackers in Berlin follow the phone of a member of the US Congress and record the calls. They know only the phone number. The test had been agreed before. ([CBS News](https://www.cbsnews.com/sanfrancisco/news/60-minutes-shows-hackers-breaking-into-cellphone-with-just-a-phone-number/)) |
| 2017 | Criminals redirect bank codes of customers in Germany and empty their accounts. ([BankInfoSecurity](https://www.bankinfosecurity.com/bank-account-hackers-used-ss7-to-intercept-security-codes-a-9893)) |
| 2019 | The same happens to customers of a bank in the United Kingdom. ([Vice](https://www.vice.com/en/article/criminals-hackers-ss7-uk-banks-metro-bank/)) |
| 2019 | Simjacker: hidden texts tell SIM cards to report where the phone is. ([CERT-EU](https://cert.europa.eu/static/MEMO/2019/TLP-WHITE-CERT-EU-MEMO-190920-1.pdf)) |
| 2023 | Citizen Lab describes how surveillance companies rent addresses in several networks to track people. ([Citizen Lab](https://citizenlab.ca/2023/10/finding-you-teleco-vulnerabilities-for-location-disclosure/)) |
| 2025 | Enea finds that a surveillance company has been hiding location requests from firewalls since late 2024. ([Enea](https://www.enea.com/insights/the-good-the-bad-and-the-encoding-an-ss7-bypass-attack/)) |
| 2025 | The United Kingdom forbids its networks to rent out addresses. ([Ofcom](https://www.ofcom.org.uk/phones-and-broadband/telecoms-infrastructure/ofcom-takes-world-leading-action-to-crack-down-on-exploitation-of-mobile-networks-by-criminals)) |

## Find and follow

### Find a phone (`find-phone`)

The classic in two steps. First the attacker asks the register "which switch serves this number?",
as every text centre does before it sends a text. The answer holds the SIM identity and the address
of the switch. Then the attacker asks that switch where the phone is, and gets the radio cell.

Messages: `sendRoutingInfoForSM`, `provideSubscriberInfo`.
Caught by: PW-201.

### Ask the register directly (`ask-register`)

The oldest trick: one question to the register, one location back. The operation exists for machines
inside one network. Many networks block it today.

Messages: `anyTimeInterrogation`.
Caught by: PW-101.

### Follow somebody all day (`follow`)

The same as "Find a phone", again and again. Every question comes from another rented address in
another network, so that no single sender looks busy. Only somebody who remembers the customer can
see the pattern.

Messages: `sendRoutingInfoForSM`, `provideSubscriberInfo` several times.
Caught by: PW-201, PW-602.

### Find a phone over 4G (`4g-find-phone`)

4G networks have the same weakness in another language. The message that updates a customer profile
can also ask for the location, when two flags are set.

Messages: `Insert-Subscriber-Data-Request` with location flags.
Caught by: PW-201.

### Ask for the SIM identity (`ask-identity`)

A number goes in, the SIM identity comes out. Almost every other attack needs it. No foreign network
has a reason to ask this.

Messages: `sendIMSI`.
Caught by: PW-102.

### Ask how to call somebody (`ask-call-route`)

The question behind every phone call. The answer holds the SIM identity and a temporary number that
shows in which area the phone is. Calls from abroad arrive at the gateway of the home network, so
nobody outside has to ask this.

Messages: `sendRoutingInfo`.
Caught by: PW-102.

### Ping a phone silently (`silent-text`)

A text with protocol id 64. The phone confirms it and shows nothing. The attacker learns that the
phone is on, and the phone sends a radio signal that can be measured nearby.

Messages: `sendRoutingInfoForSM`, `mt-forwardSM`.
Caught by: PW-403.

### Talk to the SIM card (`sim-command`)

A text that the phone hands to the SIM card without telling its owner. Old software on some SIM cards
obeys such texts, for example "send me your location". This is how Simjacker worked. In the simulator
the text holds only zeros and no command.

Messages: `sendRoutingInfoForSM`, `mt-forwardSM`.
Caught by: PW-404.

### Steal radio keys (`steal-keys`)

A network abroad asks for the keys of a customer who is not there. With fresh keys a fake mast can
look real to the phone, and the attacker can listen to what passes through it.

Messages: `sendAuthenticationInfo` several times.
Caught by: PW-301, PW-304.

### Listen to calls (`redirect-calls`)

The attacker changes the customer profile in the switch: "before every call, ask this machine".
That is a real feature, made for prepaid customers. But now the machine belongs to the attacker, who
can send each call through a recorder and on to the right person.

Messages: `sendRoutingInfoForSM`, `insertSubscriberData` with a call trigger (CAMEL).
Caught by: PW-202.

## Steal texts, calls and money

### Steal a bank code (`steal-code`)

The attacker tells the register that the phone has just arrived abroad. The register believes it, so
the next text goes to the attacker. That is the moment to log in at the bank, because the code comes
by text. When the real phone moves or makes a call, it registers again and everything looks normal.

Messages: `sendRoutingInfoForSM`, `sendAuthenticationInfo`, `updateLocation`.
Caught by: PW-301, PW-303.

### Steal a bank code, carefully (`steal-code-slowly`)

The same, but from a country so close that the journey is possible. The attacker already knows the SIM
identity and does not ask for the route first. No single thing is wrong here. PhreakWatch adds up
small doubts: a network where no customer has ever been, a switch that nobody knows, no request for
keys. If that is not enough to be sure, it pages the phone. A phone that answers in Dhaka is not
abroad.

Messages: `updateLocation`, sometimes `sendAuthenticationInfo` before it.
Caught by: PW-301, PW-303, PW-304.

### Divert incoming calls (`forward-calls`)

The attacker switches on call forwarding in the name of the customer. When the bank calls back to
check a payment, the attacker answers.

Messages: `registerSS`.
Caught by: PW-301, PW-305.

### Empty the mobile wallet (`empty-wallet`)

In many countries people send money with short codes such as `*500*...#`. The attacker sends such a
code in the name of the customer. The register passes it on, because it seems to come from a switch
where the customer is.

Messages: `processUnstructuredSS-Request`.
Caught by: PW-301, PW-305.

### Send a fake bank text (`fake-text`)

A text that is put straight into the switch. It never passes the text centre at home, so no spam
filter sees it. It can show any sender, for example the name of a bank, and phones sort it under the
real texts of that bank.

Messages: `mt-forwardSM`.
Caught by: PW-402.

### Take over a 4G registration (`4g-hijack`)

"This phone has just arrived here", in the language of 4G networks.

Messages: `Authentication-Information-Request`, `Update-Location-Request`.
Caught by: PW-301, PW-303.

## Cut a phone off

### Cut a phone off (`cut-off`)

"This customer has left, delete them", sent to the switch. The phone shows full signal, but nothing
arrives until it registers again. Attackers also use this before a takeover.

Messages: `sendRoutingInfoForSM`, `cancelLocation`.
Caught by: PW-203.

### Cut a phone off at the register (`cut-off-at-home`)

"This phone was switched off long ago", sent to the register. Calls and texts are no longer sent to
the phone.

Messages: `purgeMS`.
Caught by: PW-301, PW-305.

### Take services away (`remove-services`)

Deletes parts of the customer profile in the switch, here incoming texts.

Messages: `sendRoutingInfoForSM`, `deleteSubscriberData`.
Caught by: PW-202.

### Cut a phone off over 4G (`4g-cut-off`)

Messages: `Cancel-Location-Request`.
Caught by: PW-203.

## Get past the firewall

Many networks have a filter against the attacks above. These four go around it.

### Hide from the firewall (`hidden-field`)

This one was found in the wild. Every field of a message starts with a tag that says what the field
is. The SIM identity in a location request has the tag `80`. The rules of the encoding also allow a
long form for the same tag: `9F 00`.

```text
usual    30 12  80 08  <identity> ...
hidden   30 13  9F 00  08  <identity> ...
```

Some switches understand the long form. Some firewalls do not: they find no identity, cannot check
whose customer it is, and let the message pass. Enea has seen this in real attacks since the end of
2024 ([their report](https://www.enea.com/insights/the-good-the-bad-and-the-encoding-an-ss7-bypass-attack/)).

PhreakWatch reads every legal form and then asks: why would anybody write it like this? Normal
equipment uses the short form.

Messages: `provideSubscriberInfo` with a long tag.
Caught by: PW-201, PW-502.

### Hide behind a harmless question (`double-question`)

Two questions in one message. A filter that reads only the first one sees something harmless. Shown
by Kirill Puzankov at [HITB 2019](https://archive.conference.hitb.org/hitbsecconf2019ams/sessions/hidden-agendas-bypassing-gsma-recommendations-on-ss7-networks).

Messages: `alertServiceCentre` and `provideSubscriberInfo` together.
Caught by: PW-201, PW-305, PW-503, PW-504.

### Use an odd operation code (`odd-code`)

An operation is normally named by a short number, for example 70. The standard also has a long,
worldwide form. A filter with a list of short numbers does not find it. From
[the same talk](https://www.slideshare.net/slideshow/d1t2-bypassing-gsma-recommendations-on-ss7-networks-kirill-puzankov-pdf/267964397).

Messages: `provideSubscriberInfo` with a global operation code.
Caught by: PW-201, PW-504.

### Use the operator's own name (`borrowed-name`)

The message comes from abroad, but shows the address of the home register as its sender. A filter that
asks "does this come from the home network?" says yes. The answer goes to the real register and not to
the attacker, but for some attacks that does not matter. PhreakWatch notices that the message came in
over a link from another network.

Messages: `cancelLocation` with a forged sender.
Caught by: PW-203, PW-501.

### Other hiding places

These are not in the simulator, but [test/hiding.test.js](../test/hiding.test.js) sends them as real
bytes and checks that PhreakWatch is not fooled:

- **The second message.** The conversation opens with nothing in it, and the question comes later.
- **The second text.** The first text is harmless. The next one in the same conversation does not name
  the phone again, and it carries the command for the SIM card.
- **The reserved text type.** The standard (3GPP TS 23.040) tells phones to treat type 3 like a normal
  text. A filter that knows only the normal type looks away.
- **A false job title.** The sender says that it is a prepaid machine, so a filter for SS7 questions
  thinks that the message is not its business.
- **A service that does not exist.** The conversation opens a made-up service, and some registers
  answer all the same.

## Collect and map

### Collect numbers in bulk (`harvest`)

One number after the other: who exists, what is the SIM identity, which switch? Every single question
is normal, because every text begins with it. But no text ever follows.

Messages: `sendRoutingInfoForSM`, many times.
Caught by: PW-401.

### Map the network (`scan`)

The attacker knocks on a row of addresses to find out which machines there are.

Messages: `alertServiceCentre` to many addresses.
Caught by: PW-601.
