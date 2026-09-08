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

## THIS IS A SCAFFOLD. READ THIS PARAGRAPH BEFORE ANYTHING ELSE.

Nothing is implemented. The four layers exist with their contract names, their
real signatures and the reasoning behind each decision written into the doc
comments — and every body raises `NotImplementedError`. `NotYetPortedTest`
asserts that they do, so a later wave cannot leave one behind by accident.

What IS real: the transport contract and its decorator assembly, the connection's
one-operation-at-a-time refusal, the thread-safety obligations that are structure
rather than behaviour, the whole typed error taxonomy, the shared schema, the
worked template and the document that explains it, and the constants gate.

**No real card has ever touched this code, and neither has a real byte.** Do not
depend on it.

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

### The constants gate is not the one iOS has

This repository is public, so it must carry no card knowledge. The iOS twin
enforces that with a **denylist** naming the real identifiers. This one enforces
it by forbidding the **shape** — an unexplained multi-byte literal in library
source, a line binding a key reference to any byte, a card-specific meaning
written in prose. It therefore names nothing, and it also catches the constants
of a card nobody wrote a rule for.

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
