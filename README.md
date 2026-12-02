# EIDKit for Android

**EIDKit executes a card specification you write.**

You describe your card in a JSON file — its files and applications, its key
references, what its status words mean, and the step sequence for each
operation. You hand that file to the library at initialisation. EIDKit validates
it strictly, then runs it: PACE, secure messaging, certificate reads, PIN change,
signing.

The library itself knows nothing about your card. It ships a JSON Schema, a
strict loader, a step interpreter, the protocol engines, and a **template
profile in which every value is invented** — a complete worked example, explained
field by field in [`docs/CARD-PROFILE.md`](docs/CARD-PROFILE.md). No file
identifier, no application identifier, no key reference and no status-word
meaning belonging to a REAL card is compiled into the artifact.

The template is the thing to COPY, not the thing to run. It describes no card,
and its `card.id` is the literal string `template`, which is the handle a host
uses to refuse it at start-up:

```kotlin
require(profile.cardIdentifier != CardProfileLoader.templateCardIdentifier) {
    "no card profile was shipped with this build"
}
```
 When an issuer changes
the card, that is an edit to a data file in your application — not a release of
this library.

This is the Kotlin twin of
[`eidkit-ios`](https://github.com/SteliyanH/eidkit-ios). The two are meant to
read as translations of each other, and
[`docs/API-NAMES.md`](docs/API-NAMES.md) is the contract that binds them —
every public type and method name, and every place the two deliberately differ.

> **Status: pre-release. Not proven against a card.**
> See [Limits](#limits) before using this for anything.

---

## What it does

- **PACE** (BSI TR-03110), **Generic Mapping only**, **elliptic-curve key
  exchange** over NIST and Brainpool curves, with the parameters read from
  `EF.CardAccess` at runtime.
- **Secure messaging** (ICAO Doc 9303): the protected data objects and the send
  sequence counter, installed once when PACE succeeds and applied to every
  command after that.
- **Operations**: sign a challenge, change a PIN, unblock with a PUK, read a
  certificate and its chain — each declared as a step list in the profile.
- **Two transports**: contactless over `IsoDep`, and **USB CCID readers**, which
  iOS has no counterpart for.

## What it does not do

- No passport data groups, no document security object, no passive
  authentication.
- **No finite-field PACE.** The key exchange is elliptic-curve only. A declared
  scope boundary, not an unfinished branch: a card offering only finite-field
  Diffie-Hellman is rejected with an error that says exactly that.
- No Chip Authentication, Terminal Authentication or Integrated Mapping.
- **No PACE-CAM**, and a card offering it is refused rather than downgraded —
  see below.

## Where to go next

Five documents, one question each.

| Document | Answers |
|---|---|
| [`docs/POSITIONING.md`](docs/POSITIONING.md) | what this is, what else exists, and why none of it does this |
| [`docs/CARD-PROFILE.md`](docs/CARD-PROFILE.md) | how to write the profile your card needs, field by field |
| [`docs/HOST-NFC-SESSION.md`](docs/HOST-NFC-SESSION.md) | how to own the reader session, on NFC and on USB |
| [`docs/ENGINEERING-DECISIONS.md`](docs/ENGINEERING-DECISIONS.md) | why the surprising parts are shaped the way they are |
| [`docs/API-NAMES.md`](docs/API-NAMES.md) | the public surface, as a contract binding both platforms |

## Limits

The whole library is implemented — there is no stub and no `NotImplementedError`
in either module's main source — and the suite runs green under `./gradlew
test`. How many tests that is, is asserted by CI rather than written here,
because a count in a README is a claim that goes stale in silence. What is
actually unproven is narrower and harder:

* **One real card has met this code, and the fix it forced is not yet
  re-proven.** That card found a defect every test had missed: secure messaging
  passed warning-status responses up without verifying them
  (`SecureMessagingWarningStatusTest` now covers it). A green CI run is not
  card proof and must never be described as one. Proof against a real card, run
  through a consuming application, is the bar for a tagged release.
* **Nothing is released.** The repository is pushed, but there is no tag and no
  artifact.
* **What needs a device has no device test.** `NFCCardTransport` and
  `CCIDCardTransport` live in `eidkit-android` behind the `NFCLink` and
  `CCIDBulkLink` seams, so every decision above the seam is executed on a plain
  JVM against a fake. What still needs a device is listed in each transport's
  KDoc and is about ten lines long — none of it a decision.
* **No thread sanitizer.** There is no JVM equivalent on this toolchain, so the
  thread-safety contract rests on review and `ThreadSafetyContractTest`. That is
  a genuinely weaker position than the iOS twin's, and it is stated rather than
  implied to be parity.
* **No Chip Authentication, Terminal Authentication or Passive Authentication**,
  no finite-field PACE, and no passport data groups. Each is a declared boundary
  with a refusal a caller can see —
  [`docs/POSITIONING.md`](docs/POSITIONING.md) has the reasoning for each.

---

## Use

Nothing is published yet, so there is no dependency coordinate to paste. Build
the two modules from source: `eidkit-core` is the plain Kotlin/JVM library you
write against, and `eidkit-android` carries the two platform transports. Depend
on both unless you are supplying your own transport.

```kotlin
// The profile comes from YOUR assets. There is no default and no discovery.
val profile = assets.open("card-profiles/my-card.json").use {
    CardProfileLoader.load(it)
}

// Fail at launch, not with a card against the phone.
profile.validate(
    requiringOperations = listOf(
        StandardOperation.establishSession,
        StandardOperation.signChallenge,
    ),
)
require(profile.cardIdentifier != CardProfileLoader.templateCardIdentifier) {
    "no card profile was shipped with this build"
}

// YOUR APP OWNS THE READER SESSION. EIDKit is handed a handle you already
// connected. See docs/HOST-NFC-SESSION.md for the complete host, which is where
// the connect, the single-card check, the cancel path and the teardown live.
// One connection carries ONE operation at a time; a second concurrent one is
// refused with TransportError.SessionAlreadyInProgress.
val reader = EIDReader(profile, DirectCardConnection(NFCCardTransport(isoDep)))

try {
    // `digest` defaults to SigningDigest.default, which is sha256. It is what
    // your verifier must recompute over the challenge's UTF-8 octets;
    // SigningDigest cannot name SHA-1.
    val signed = reader.signChallenge(challenge, pin, can, CardKeyType.rsa)
    send(signed.signatureBase64, signed.certificateBase64)
} catch (e: CardError.WrongPin) {
    // Typed, with the retry counter intact. Never match on an error's text.
    showRetryCounter(e.attemptsLeft)
} catch (e: CardError.PinSuspended) {
    // One attempt left, and the card will not spend it until the CAN has
    // been proved. No PIN was sent. Ask for the CAN and run it again.
    askForCan()
} catch (e: CardError.AuthenticationMethodBlocked) {
    showBlocked()
}
```

The loader is strict. An unknown field, a missing required field, a bad
enumeration value, an unsupported `schemaVersion` or a reference to something
nothing defines is a hard failure **at load**, so a malformed profile never
reaches a card. Profiles load from bytes or streams only: there is no
URL-taking loader and no indirection to add network loading behind. Treat a
profile as code for review purposes — one that redirects which file a
certificate is read from is security-relevant.

## Two behaviours to know before you choose this library

Both are refusals, and both are refusals a caller can see.

### PACE-CAM is REFUSED, not performed

PACE runs **Generic Mapping only**. A card announcing Chip Authentication Mapping
or Integrated Mapping is refused with `CardError.UnsupportedMappingType`, thrown
before MSE:Set AT, so no command is ever sent under a protocol whose semantics do
not exist in this code.

CAM performs Generic Mapping in step 2 and differs in step 4, where the chip
returns encrypted chip-authentication data alongside its authentication token.
That object is the whole point of CAM: it is the evidence that the chip holds a
genuine static key pair, and verifying it is the entire difference between CAM
and Generic Mapping. **This library does not verify it.** So a CAM card used to
be run through the Generic Mapping ceremony, secure messaging was installed, and
PACE reported success while the one property the card advertised CAM in order to
prove had never been checked. A protocol that is not implemented must fail, not
quietly become the weaker one standing next to it. If your card offers only CAM,
this library will not talk to it, and that is the correct outcome.

### What a host's signature is actually over

`signChallenge` takes a `digest` parameter. **The card signs that digest of the
UTF-8 octets of the challenge exactly as you supplied them.** Nothing is
prepended, this library constructs no DigestInfo, and no encoding is applied to
the challenge first — your verifier recomputes the same digest over the same
octets.

**That is a checked claim, not a goal, and it is now checked TWICE.** The step
list is written by the PROFILE, so the loader binds the output: the step
producing the value you get back must be the signing command, must send this
library's own digest of the challenge, and must run after that digest is
computed. A profile that hashes afterwards, or returns bytes read off a card
file, is refused at load.

**And the value is checked again at the moment it is handed back**, because some
of what the interpreter does is not visible in a step list — the key a step
writes when it declares none, which entry a dotted name resolves against, and
what a `pso` you parameterised actually computed. Every value carries a record of
where it came from, and `signChallenge` returns only the card's answer to a
signing command that was sent this library's digest of YOUR challenge, taken with
the digest YOU chose, and only when exactly one such answer was kept. It does not
claim your signature verifies, and it does not claim to read a card's command
parameters; it establishes where the octets came from.
[`docs/ENGINEERING-DECISIONS.md`](docs/ENGINEERING-DECISIONS.md) §11 has the
profiles that argument exists to reject, and what it still does not bind.

**SHA-256 is the floor, and the floor is the TYPE rather than a check.**
`SigningDigest` has three entries — `sha256` (the default), `sha384`, `sha512` —
and **no `sha1`**, so a SHA-1 signature cannot be asked for. Do not confuse this
with key derivation, which still follows ICAO 9303-11 §9.7.1 unchanged: that rule
selects SHA-1 for Triple-DES and AES-128, and it is correct where it lives. The
two are decoupled. Deriving the SIGNING digest from it would let an object
identifier read out of `EF.CardAccess` — the untrusted peer — choose what a
qualified signing key signs.

---

## What is Android-only, and it is a real capability

**USB CCID readers.** iOS is contactless-only; CoreNFC has no counterpart. It is
modelled as a capability the transport advertises — `isRemovable` and the length
fields — and never as an assumption a layer above makes. No code above the
transport layer may ask which kind of reader is attached; that leak is one of the
eleven catalogued divergences between the two predecessor implementations.

---

## The two modules, and why there are two

```
eidkit-core     plain Kotlin/JVM.  Transport contract and decorator chain,
                card session, card profile, protocol engines, operations,
                errors. Runs under `./gradlew test` with no emulator, no
                device and no card.

eidkit-android  AGP library.  IsoDep, USB CCID, and nothing else.
```

The reasoning is the contract's §2.1 restated: a component the platform makes
untestable does not belong in a library whose whole claim is that it is verified.
On iOS that component was deleted. Here it cannot be — NFC and CCID are the
point — so it is **isolated** instead, in a module small enough to read in one
sitting. Nothing in `eidkit-core` imports `android.*`.

---

## The host owns the reader session

The library owns no `IsoDep`, no `NfcAdapter`, no `UsbManager` and no `Activity`,
and its manifest declares no permission and no hardware feature. Your application
obtains a live handle and hands it over:

```kotlin
val transport = NFCCardTransport(isoDep)          // you connected it
val reader = EIDReader(profile, DirectCardConnection(transport))
```

See `docs/HOST-NFC-SESSION.md`. This is what the predecessor Android application
always did; iOS added session ownership during its extraction and has given it
back.

---

## Gates

Run in `.github/workflows/gates.yml`, and these are the commands, not a
paraphrase of them:

```
tools/no-card-constants.sh     # first, always, on the full history
./gradlew analyze              # ktlint, plus explicitApi and warnings-as-errors
./gradlew test
./gradlew assemble
```

### No card constants

This repository is public and carries no card-specific identifier, credential
reference or status-word reinterpretation — not in code, tests, fixtures, docs,
comments or commit messages. **The rules forbid a SHAPE, not a list of values.**
`tools/card-constants.rules` names no card constant at all: it describes the
shapes card knowledge takes — an unexplained multi-byte literal in library
source, a line binding a key reference to any byte, a card-specific meaning
written in prose. That is strictly stronger for the property that matters,
because it catches the constants of a card nobody wrote a rule for, and because
a denylist has to name what it forbids and so becomes the leak it was built to
prevent. A private denylist can still be supplied from outside the repository
through `EIDKIT_EXTRA_RULES`, and it is applied to every record without
exception. The iOS twin holds the identical position.

The cost is friction: every legitimate ISO 7816-4 byte needs one line of
justification, an inline `spec-cite` marker or an allowlist entry naming the
exact path and the exact value.

The scanner proves itself against two corpora of invented values before it will
scan anything, and it fails closed on every missing input rather than reporting
a clean scan that read nothing.

---

## Attribution

The predecessor this library is extracted from is **not** independent work. It is
a Swift-to-Kotlin translation of AndyQ/NFCPassportReader with the upstream notice
stripped. `NOTICE` records that evidence and restores the MIT attribution, and it
states exactly which files in THIS repository are attributed and why the rest are
not.

A further claim once stood here: that the upstream is itself a port of JMRTD, so
an LGPL-3.0 obligation travels downstream with it, and that this blocked
publication. **It was never verified and it is withdrawn.** `NOTICE` says so in
the same words the iOS twin's `NOTICE` uses -- a record that lives in one
repository while the other asserts it lives in both is not a record.

---

## Licence

MIT. See `LICENSE` and `NOTICE`.
