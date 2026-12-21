# Relay attacks on ISO 14443: build one against my own setup, then catch it

Study plan and lab notes. The goal is defensive: understand why NFC relays work, measure what
they cost in time, and build a timing check that detects them.

**Scope and ethics.** Only my own readers, tags and test cards. No payment cards, no mobile
wallets, no third-party systems. Relaying someone else's card is fraud.

## The idea

```
[my tag] <-NFC-> [PN532 #1: reader] == USB/host == [PN532 #2: card emulation] <-NFC-> [my reader app]
```

The relay never touches the cryptography. Every frame is forwarded unchanged, so authentication
succeeds. What breaks is the assumption "NFC means the card is within a few centimetres".

## Why it works: timing per layer

| Layer | Delay tolerance | Relay difficulty |
|---|---|---|
| ISO 14443-3 (anticollision, MIFARE Classic Crypto1 auth) | Short, fixed response times | Hard |
| ISO 14443-4 / ISO-DEP (APDUs: DESFire, NTAG 424, EMV) | The card can request more time with **WTX** (waiting time extension) | Easy |

## Phases

### 1. Theory
- [ ] ISO 14443-3 vs -4: frame delay time, frame waiting time (FWT), S(WTX)
- [ ] Distance bounding (Brands and Chaum, 1993): why round-trip time bounds distance
- [ ] Proximity Check in MIFARE Plus / DESFire EV2+ (public NXP documentation)
- [ ] Public research on EMV relay resistance (theory only)
- [ ] Output: `docs/relay.md`, a one-page explanation in my own words

### 2. Driver work (pn532-go)
- [ ] `InDataExchange` (0x40): send APDUs to an ISO-DEP tag as reader
- [ ] Card emulation: `TgInitAsTarget` (0x8C), `TgGetData` (0x86), `TgSetData` (0x8E)
- [ ] Tests with a fake `Transport`, as the existing ones do
- [ ] Note the PN532 emulation limits (for example, the UID cannot be freely chosen)

### 3. Baseline
- [ ] Measure APDU round-trip time between my reader and my ISO-DEP tag, direct, N≥1000 samples
- [ ] Record the distribution (median, p99), not a single number

### 4. The relay
- [ ] Host program: reader on PN532 #1, emulator on PN532 #2, forward APDUs both ways
- [ ] Measure the added latency, local first, then over a network hop
- [ ] Contrast: try the same against MIFARE Classic and document why it fails or struggles

### 5. The detection
- [ ] A timing check on the reader side: a threshold derived from the baseline distribution
- [ ] Report false positives and false negatives, and how WTX changes the picture
- [ ] Output: writeup with the "direct vs relay" histogram and the chosen threshold

## Hardware

| Item | Why |
|---|---|
| PN532 #1 (have) | Reader side |
| PN532 #2 (to buy) | Card emulation side |
| ISO-DEP tag: MIFARE DESFire EV2/EV3 or NTAG 424 DNA (to buy) | The relay target. ISO 14443-4, so APDUs and WTX |
| MIFARE Classic S50 (comes with the PN532 kits) | The contrast case |
