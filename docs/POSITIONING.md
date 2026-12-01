# EIDKit for Android

**EIDKit executes a card specification you write.**

You describe your card in a JSON file — its files and applications, its key
references, what its status words mean, and the step sequence for each operation.
You hand that file to the library at initialisation. EIDKit validates it strictly,
then runs it: PACE, secure messaging, certificate reads, PIN change, signing.

The library itself knows nothing about your card. It ships a JSON Schema, a strict
loader, a step interpreter, the protocol engines, and a template profile in which
**every value is invented** — a complete worked example, the thing to copy rather
than the thing to run. No file identifier, no application identifier, no key
reference and no status-word meaning belonging to a real card is compiled into the
artifact. When an issuer changes the card, that is an edit to a data file in your
application — not a release of this library.

This is the Kotlin twin of `eidkit-ios`. The two are meant to read as
translations of each other, and the ways they legitimately differ are the subject
of the last section here.

**Where to go next.** [`../README.md`](../README.md) gets you running.
[`CARD-PROFILE.md`](CARD-PROFILE.md) is how you write the profile.
[`HOST-NFC-SESSION.md`](HOST-NFC-SESSION.md) is how you own the reader session, on
NFC and on USB. [`ENGINEERING-DECISIONS.md`](ENGINEERING-DECISIONS.md) is why the
surprising parts are shaped the way they are. [`API-NAMES.md`](API-NAMES.md) is
the cross-platform contract.

---

## What else exists, and why none of it does this

The landscape splits cleanly and unhelpfully in two: **permissively licensed
libraries are passport-only, and the libraries that understand a national eID
application are either copyleft or hard-wired to one country's card.** Nothing in
it is specification-driven.

### open-eid/nfc-Android-lib — MIT

Architecturally the closest thing that exists on this platform, and the reason to
read it before writing anything. It splits transport from protocol the way this
library does, it handles NFC and USB readers, and it is actively maintained under
a licence that permits use.

It is also hard-wired to one country's cards. The file identifiers, the
application structure, the PIN semantics — all of it lives in code. That is
entirely reasonable for a library with one issuer to serve, and it is precisely
the difference here: **their card knowledge is compiled in; ours is a JSON file
the host project owns.**

### JMRTD — LGPL-3.0

The mature Java implementation, alive, and it does implement PACE. Two problems.
It offers nothing for an eID application — no signing key, no certificate slots,
no PIN change. And under LGPL, the moment you patch it for a card quirk you have
acquired a publication obligation. For a library whose entire purpose is
absorbing undocumented card quirks, that is the wrong licence to build on.

### Open eCard — GPL-3.0

The only shipping open-source implementation of genuinely declarative card
profiles, via ISO/IEC 24727 and BSI TR-03112 CardInfo XML. It is the intellectual
ancestor of the profile design here.

What was taken is the *taxonomy* — the idea that file layout, key references and
status-word meanings are data, while cryptographic protocols are code registered
by name. What was deliberately not taken is the generality. Nor the code: the
licence makes that impossible for a closed consuming application.

### AndyQ/NFCPassportReader (MIT) and AusweisApp (EUPL + Qt LGPL)

References rather than competitors. The first is a passport reader and does not
claim to be an eID library; there is no concept of an eID application, a PIN-gated
signing key, or a certificate chain held in card files. See `NOTICE` for the
attribution history that connects it to this project. AusweisApp is an excellent
TR-03110 reference implementation — read it; its licence makes linking it into a
closed application a decision to take with a lawyer, not casually.

### YubiKit — Apache-2.0

The best-executed mirrored two-platform smart-card SDK in existence:
`Connection` → `SmartCardProtocol` → per-application `Session`. That layering is
copied here more or less directly, including the discipline of giving the Kotlin
and Swift types identical names so the two codebases read as translations of one
another.

---

## What is actually different here

### 1. The card is described, not compiled in

Every library above encodes one card — or one document standard — in its source.
EIDKit encodes none. The consuming project keeps its own specification in its own
repository and hands it over at initialisation; there is no default, no bundled
fallback, and no discovery.

Two consequences worth stating separately. A card change is a data edit in the
application rather than a library release. And a project whose card specification
is confidential can keep it entirely outside this library — nothing about the card
need ever appear in a dependency, in a build artifact, or in a public repository.

### 2. The profile is data, not a program

The interpreter understands a closed set of step kinds plus per-step `expectSw`,
`onSw` and `requires`. There are no loops. There is no expression evaluator. When
a step needs real logic — hashing a challenge, deriving a key — it names a
`native` operation registered in code; it does not attempt to describe the
computation.

This is a deliberate limit, and it is the lesson of every project that tried to
build a general smart-card DSL: they all ended up embedding a scripting language,
and then owning its security surface. The hard line is that **if a proposed
profile field would require the interpreter to grow a loop or an expression
evaluator, it belongs in code.**

Cryptography is on the code side of that line without exception. PACE, key
derivation and send-sequence-counter handling are parameterised by object
identifiers read from the card at runtime — the card says which algorithm applies,
and the profile may not override it.

Because the profile decides what the card sees, the claims this library makes
about it are enforced at LOAD rather than hoped for. See
[`ENGINEERING-DECISIONS.md`](ENGINEERING-DECISIONS.md) §11.

### 3. ISO 7816-4 plumbing is a decorator chain

```
CardTransport
  └ ExtendedLengthAdapter      honours the link's real limits
    └ GetResponseWrapper       61xx chaining — bounded
      └ WrongLengthRetryWrapper  6Cxx retry with the length the card asked for
        └ SecureMessagingWrapper installed once, after PACE succeeds
          └ LoggingWrapper / RecordingWrapper
```

Two things this buys that inline handling does not.

**Secure messaging becomes structurally impossible to forget.** The
implementations this was extracted from performed an optional check on every
single send — if one call site omitted it, that APDU went out in the clear. As a
wrapper installed once, there is no call site to forget.

**Chunked reads become a transport concern.** The card layer asks for N bytes; the
transport decides the chunk size from the link's actual capabilities and degrades
if the reader cannot sustain it. Card logic does not branch on which kind of
reader is attached — which on this platform is not a hypothetical, because there
are two.

The `61xx` chain is **bounded**: a card that keeps answering "more data available"
forever cannot hang a read. The cap lives in the library rather than being left to
the caller, and that matters more here than on iOS: a contactless session's own
timeout is an iOS property, and a USB reader has no such timeout at all.

### 4. Two platforms that are translations of each other

This project exists because two hand-maintained implementations of the same
protocol drifted apart: differing chunk sizes, differing error handling, a
hardcoded key type on one side, a feature present on one platform and missing on
the other — and, most seriously, a response-integrity check that one platform
performed and the other only appeared to.

[`API-NAMES.md`](API-NAMES.md) records every public type and method name as a
binding contract for both platforms, and names every place they deliberately
differ. The shared artefacts go further: the JSON Schema, the template profile,
[`CARD-PROFILE.md`](CARD-PROFILE.md) and the specification corpus are
byte-identical across the two repositories and pinned by SHA-256 here, so an edit
on one side alone fails this side's build and names the file.

`explicitApi()` is on, which matters more in Kotlin than it sounds: declarations
are public by default here where Swift's are not, so without it the surface
API-NAMES is a contract over would grow by accident and be ABI forever.

### 5. The cryptography is proven against specifications, not against hope

- Known-answer vectors from ICAO Doc 9303, BSI TR-03110, RFC 4493, NIST SP
  800-38A and SP 800-38B — **none of them produced by the code under test**, and
  each trusted only where two independent sources agree.
- The published PACE worked example replayed end to end through the real
  ceremony, so the ORDER the data objects are exchanged in is pinned and not only
  the arithmetic.
- The corpus is the SAME FILE as the iOS twin's, pinned by SHA-256, because two
  implementations that agree with each other can be wrong together.

What that evidence does not establish is written down beside it, in
[`ENGINEERING-DECISIONS.md`](ENGINEERING-DECISIONS.md) §12 — including the one
respect in which the evidence here is genuinely weaker than the twin's.

---

## What is Android-only, and it is a real capability

**USB CCID readers.** iOS is contactless-only; CoreNFC has no counterpart and
Apple offers no external-reader API for this. If your deployment involves a desk
reader rather than a phone held against a card, this is the platform that can
serve it.

It is modelled as a capability the transport advertises — `isRemovable` and the
length fields — and never as an assumption a layer above makes. **No code above
the transport layer may ask which kind of reader is attached**, and that rule is
not stylistic: a reader-kind check leaking upward into card logic is one of the
catalogued divergences between the two predecessor implementations.

`CCIDCardTransport` speaks the CCID bulk protocol behind a `CCIDBulkLink` seam,
exactly as `NFCCardTransport` speaks to `IsoDep` behind an `NFCLink` seam, so
every decision above either seam runs on a plain JVM against a fake.

---

## What this is not

A positioning document that only lists strengths is worth nothing. In plain terms:

**One real card has met this code, and it found a defect.** Every test is
synthetic. The cryptographic primitives are checked against published vectors,
which is meaningful, but the first real card still found what the suite missed:
secure messaging passed warning-status responses up without verifying them.
That is fixed and covered by tests, but the fixed build has not yet completed a
session with physical hardware. A green CI run is not card proof and must never
be described as one. Treat this as unproven until it does.

**Nothing is released.** The repository is pushed, but there is no tag and no
artifact.

**There is no thread sanitizer here, and that is a real gap against the twin.**
Kotlin has no `Sendable` and there is no JVM equivalent on this toolchain, so the
thread-safety contract in [`API-NAMES.md`](API-NAMES.md) §1.1 rests on review plus
`ThreadSafetyContractTest`. iOS has a compiler that collects the same debt
automatically and a sanitizer run over the suite. This is stated rather than
implied to be parity.

`ByteArray` is the second half of that problem: Swift's `[UInt8]` is a value type
and copies itself, a `ByteArray` does not, and no compiler will mention a caller
writing into an array it was handed. Every boundary in this repository copies in
and copies out, by hand.

**BouncyCastle is a runtime dependency and it is load-bearing.** It is required
for Brainpool curves, which the Android platform providers do not offer and which
BSI TR-03110 makes the default domain-parameter family for PACE. It is fetched at
build time, not vendored; it is pure Java, so there is no JNI, no per-ABI
packaging and no page-alignment migration. It is also reached by TYPE and never
through a provider lookup — see
[`ENGINEERING-DECISIONS.md`](ENGINEERING-DECISIONS.md) §2, which matters because
the platform ships a stripped BouncyCastle of its own under the same name.

**Finite-field PACE is out of scope.** The key exchange is elliptic-curve only,
and that is a decision rather than a gap. TR-03110 makes Brainpool elliptic curves
the default for eID, every card this library is aimed at offers them, and carrying
a second key-agreement path that no target card exercises would be untested code
on the most security-sensitive page of the ceremony. A card offering only
finite-field Diffie-Hellman is refused with an error naming that reason.

**There is no Chip Authentication, Terminal Authentication, or Passive
Authentication.** If your threat model requires verifying that the data on the
card was signed by a legitimate issuer, this library does not do that today, and
you should not assume otherwise because it says "PACE" somewhere.

**PACE-CAM is REFUSED, not performed.** Chip Authentication Mapping performs
Generic Mapping in step 2 and differs in step 4, where the chip returns encrypted
chip-authentication data alongside its authentication token. That object is what
CAM exists for: it is the evidence that the chip holds a genuine static key pair,
and verifying it is the whole of the difference between CAM and Generic Mapping.
This library does not verify it, so a card announcing CAM is refused with
`CardError.UnsupportedMappingType` before any command is sent, and Integrated
Mapping is refused at the same point. **A protocol that is not implemented must
fail, not quietly become the weaker one standing next to it.** If your card offers
only CAM, this library will not talk to it, and that is the correct outcome rather
than a gap to work around.

**A host's signature is over the chosen digest of the challenge's UTF-8 octets,
and nothing else.** Nothing is prepended, no DigestInfo is constructed, and no
encoding is applied to the challenge first — your verifier recomputes the same
digest over the same octets. `SigningDigest` offers `sha256` (the default),
`sha384` and `sha512`, and **has no `sha1`**, so the floor is the type rather than
a check that could be argued around. Key derivation still follows ICAO 9303-11
§9.7.1 unchanged; the two are decoupled, not merged.

**The certificate reader's name and algorithm rendering is this platform's own,
and nothing here can prove it matches the twin's.** iOS renders distinguished-name
attributes and algorithm identifiers through OpenSSL; BouncyCastle spells some of
them differently. The tables here are written to OpenSSL's spelling so the two
agree, and the tests pin this platform's rendering so it cannot drift silently —
but agreement between the platforms needs real certificates read on both, and that
is card work.

**There is no card-recognition tree.** The loader validates against exactly the
profile it is handed. Designing automatic card detection against a sample size of
one would be guesswork; the schema leaves room for it as an additive change later.

---

## Who should use this

Someone building an application against a specific eID card, who needs the eID
application rather than the passport application, who cannot accept a copyleft
obligation, and who is prepared to write and maintain the profile describing their
own card — and to verify it against real hardware before trusting it. If the
deployment involves a USB desk reader, this is the platform that can serve it at
all.

Anyone who needs passport reading with document verification is better served by
the projects above.
