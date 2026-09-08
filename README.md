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
[`eidkit-ios`](https://github.com/SteliyanH/eidkit-ios). The two are
meant to read as translations of each other: `docs/API-NAMES.md` in the iOS
repository is the binding contract for both, and `docs/API-NAMES.md` here is the
ledger saying how far this side has got.

---

## STATUS — READ THIS BEFORE ANYTHING ELSE

**This section used to say "THIS IS A SCAFFOLD … nothing is implemented … every
body raises `NotImplementedError`". That stopped being true and the paragraph
did not move.** The port is complete: no `TODO()` and no `NotImplementedError`
remain in either module's main source, and `NotYetPortedTest` says so in its own
words — the scaffold has run out, and the file now holds only the assertions
that outlive the port. The full suite runs green under `./gradlew test`; how many
tests that is, is asserted by CI rather than written here, because a count in a
README is a claim that goes stale in silence.

A false "do not depend on this" is the warning people learn to ignore, so it is
corrected rather than softened. The real limits are narrower and harder:

* **No real card has ever touched this code.** A green CI run is not card proof
  and must never be described as one. Proof against a real card, run through a
  consuming application, is the bar for a tagged release — `war-council.yaml`,
  PROOF LADDER.
* **Nothing is published.** No remote, no tag, no artifact.
* **What needs a device has no device test.** `NFCCardTransport` and
  `CCIDCardTransport` live in `eidkit-android` behind the `NFCLink` and
  `CCIDBulkLink` seams, so every decision above the seam is executed on a plain
  JVM against a fake. What still needs a device is listed in each transport's
  KDoc and is about ten lines long — none of it a decision.
* **No thread sanitizer.** There is no JVM equivalent on this toolchain, so the
  thread-safety contract rests on review and `ThreadSafetyContractTest`. That is
  a genuinely weaker position than the iOS twin's, and it is stated rather than
  implied to be parity.

---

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

**THAT SENTENCE IS A CHECKED CLAIM AND NOT A GOAL, AND IT WAS THE OTHER WAY ROUND
UNTIL RECENTLY.** It is a statement about a step list the PROFILE writes, made by
the library that runs it. Three profiles could satisfy every rule the loader had
and break it completely: one that hashed AFTER the signing command, so the card
signed bytes an earlier step had read off a card file; one with no `pso` at all,
returning a `generalAuthenticate` over the holder's PIN as the signature; and one
that returned bytes off a card file directly. `CardProfileLoader` now binds the
OUTPUT — the step that writes the key this method returns must be the signing
command, must send this library's own digest of the challenge, and must run after
that digest is computed — so the sentence above is refused at load rather than
hoped for. `eidkit-core/.../profile/ProfileRefusals.kt` states the five
conditions and what each one is for.

WHAT IT STILL DOES NOT SAY IS WHICH PSO OPERATION THE PROFILE ASKS FOR. P1 and P2
come from the profile, and this library will not read meaning into a card's
parameter bytes — that is the same boundary it holds everywhere else. The value
sent is bound; the instruction it is sent with is the profile's.

```kotlin
// `digest` defaults to SigningDigest.default, which is sha256.
val signed = reader.signChallenge(challenge, pin, can, CardKeyType.rsa)
```

**SHA-256 is the floor, and the floor is the TYPE rather than a check.**
`SigningDigest` has three entries — `sha256` (the default), `sha384`, `sha512` —
and **no `sha1`**, so a SHA-1 signature cannot be asked for. It used to be derived
from the negotiated PACE cipher through ICAO 9303-11 §9.7.1, which is a
key-derivation rule and is correct where it lives; it selects SHA-1 for
Triple-DES and AES-128, the commonest configuration in the field. A qualified
signing key was therefore signing a SHA-1 digest, chosen by an object identifier
read out of `EF.CardAccess` — the untrusted peer. Key derivation still follows
§9.7.1 unchanged; the two are decoupled, not merged.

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

Defined in `war-council.yaml`, run in `.github/workflows/gates.yml`, and these
are the commands, not a paraphrase of them:

```
tools/no-card-constants.sh     # first, always, on the full history
./gradlew analyze              # ktlint, plus explicitApi and warnings-as-errors
./gradlew test
./gradlew assemble
```

### The constants gate, and a sentence about the iOS twin that had to go

This repository is public, so it must carry no card knowledge. It enforces that
by forbidding the **shape** — an unexplained multi-byte literal in library
source, a line binding a key reference to any byte, a card-specific meaning
written in prose. It therefore names nothing, and it also catches the constants
of a card nobody wrote a rule for.

**This section used to say the iOS twin "enforces that with a denylist naming
the real identifiers".** That was true when it was written and has been false
since the purge. The iOS rules file WAS a denylist; the scanner excluded that
file from its own scan; the complete card specification therefore sat in a
published repository inside the guard meant to prevent exactly that; and the
rules there were rewritten to forbid the shape, as they do here. Both
repositories now name nothing. Leaving the sentence standing was worse than an
ordinary stale line — a public repository telling readers that its sibling
contains real card identifiers is an invitation to go and look.

The cost is friction: every legitimate ISO 7816-4 byte needs one line of
justification, an inline `spec-cite` marker or an allowlist entry naming the
exact path and the exact value. On the founding tree that is four markers and
four entries across fifty files.

It proves itself against two corpora of invented values before it will scan
anything, and it fails closed on every missing input. Both properties were earned
rather than assumed: the corpus caught the bare-hex pass firing on the English
word `header`, and the record floor caught `git ls-files -z` being read into a
bash variable — which cannot hold a NUL byte, so the scan read nothing and would
otherwise have printed "clean".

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
