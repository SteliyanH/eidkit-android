# EIDKit for Android — mirror status

**The contract lives in `eidkit-ios/docs/API-NAMES.md`.** This document does not
restate it and must not be read as a second copy of it: two copies of a contract
is the failure mode the contract exists to prevent. What lives here is the
**ledger** — one row per contract type, saying whether this platform has it, and
in what state.

**Last verified against the source tree:** 2026-09-08 (the security remediation:
§1.1's overlap contract is now a REFUSAL owned by each stateful transport, §5
gains `SigningDigest` and the PACE-CAM refusal, §6's constructor loses
`recordTranscripts` and `signChallenge` gains `digest`, and a profile whose
`establishSession` writes is refused at load. The two platform transports landed
before that, and with them the last stub: `NFCCardTransport` speaks to `IsoDep`
and `CCIDCardTransport` speaks USB CCID, both through a seam thin enough that
everything either of them DECIDES runs on a plain JVM. **Nothing in this
repository raises `NotImplementedError` any more.**).
**Contract revision covered:** the 2026-09-08 revision of the iOS document,
including §1.1 (thread safety, the overlap refusal, and — added 2026-09-10 —
`OperationContext`, whose guarantee DIFFERS between the platforms and is written
out separately for each), §2.1 (the host owns the
reader session), §2.2 (`CardSessionStatus` is two cases), §5.1 (`SigningDigest`
and what a signature is over) and §6.3 (the `PreWriteCheck` seam and the
load-time refusal).

> **COORDINATES SETTLED, 2026-09-08.** The Kotlin package is
> `io.github.steliyanh.eidkit` and the Maven group is `io.github.steliyanh`.
> They used to be `io.github.eidkit`, which named an `eidkit` GitHub
> organisation **that is not owned** — it had been inferred from the shared
> schema's `$id`. The `io.github.<org>` convention resolves to the account whose
> ownership can be PROVEN to Maven Central, and that is the personal
> `github.com/SteliyanH`. `eidkit` stays as the trailing package segment and as
> the module names `eidkit-core` / `eidkit-android`, where it is the library's
> NAME rather than a claim of ownership. The shared artefacts' `$id` host moved
> to `raw.githubusercontent.com/SteliyanH/` in the same review and both
> `SharedArtefactParityTest` digests were re-pinned. Binding statement: the iOS
> contract, `docs/API-NAMES.md` rule 6.

---

## How to read the status column

| Status | Means |
|---|---|
| **present** | Implemented, with tests. Behaves. |
| **stub** | The type exists with the contract NAME, the real SIGNATURE and the doc comment that carries its reasoning. Its body raises `NotImplementedError`. `NotYetPortedTest` asserts that it does, so one cannot be left behind by accident. |
| **not yet ported** | Does not exist in this repository at all. |
| **deleted** | Removed from the contract on BOTH platforms. Must not be implemented here. |

A stub is not a placeholder for a decision — the decisions are made and written
into the doc comments. It is a placeholder for **bytes**, and no bytes are ported
by transcription.

**What everything here lands behind is a SPEC-DERIVED ORACLE, and deliberately
not a byte-parity harness against the predecessor.** The published known-answer
corpus is held byte-identical to the twin's copy and pinned by SHA-256 in
`SpecVectorCorpusTest`, beside the three SHA-256-pinned shared artefacts and a
transport-level ceremony test. That is a STRONGER bar than parity, not a
relaxation, and the reason is the objection this repository already applies one
level down: **a symmetric-agreement test is blind to a shared defect.** The
predecessor is a translation of an upstream whose defects are itemised, so
agreeing with it byte for byte would have certified them.
`docs/ENGINEERING-DECISIONS.md` §12 states what the corpus pins and what it
cannot prove.

**There are no stubs left.** The column is kept because one may be added later,
and because `NotYetPortedTest` is the mechanism that stops one being left behind
by accident.

---

## 1. Transport

| Contract name | Status | Where |
|---|---|---|
| `CardTransport` | **present** | `transport/CardTransport.kt` |
| `CardTransportCapabilities` | **present** | `transport/CardTransport.kt` |
| `CardTransportWrapper` | **present** | `transport/CardTransport.kt` |
| `CardTransportChain` | **present** | `transport/CardTransportChain.kt` — assembly order is pinned by `NotYetPortedTest` |
| `ExtendedLengthAdapter` | **present** | `transport/wrappers/` — refuses an overlong body, clamps an extended Le on a short-only link |
| `GetResponseWrapper` | **present** | `transport/wrappers/` — the 61xx chain, BOUNDED by `maxExchanges`, overridable per instance |
| `WrongLengthRetryWrapper` | **present** | `transport/wrappers/` — 6Cxx, retried EXACTLY once |
| `SecureMessagingWrapper` | **present** | Lock, `install(algorithm, ksenc, ksmac, ssc)`, `remove`, `isEstablished` and `transceive`. OWNS the `SecureMessaging` it builds and never hands it out — §1.1a. The session is claimed in one guarded step and used outside the lock, because holding a `ReentrantLock` across a suspension point deadlocks a dispatcher. Carries assertion 2 of 3. Its place in the ASSEMBLED chain — 61xx below it, recording above it — is pinned by `TransportWrapperTest`. |
| `RecordingWrapper` | **present** | Guarded mutation, snapshot `transcript`, `redactValue`, and a failed exchange is not recorded. Redacts by PROVENANCE — §1.3. The GUARD, as distinct from the snapshot, is pinned under genuine parallel callers. |
| `LoggingWrapper` | **present** | Header, two lengths and status word. Never a body. |
| `ReplayTransport` | **present** | Cursor claimed and advanced as one step, before the divergence check — pinned under contention, by counting rather than by reading the field. |
| `TranscriptEntry` | **present** | Arrays copied in and out. |
| `CommandAPDU` | **present** | Codec for all seven ISO cases; an empty body normalises to absent, as CoreNFC does. |
| `ResponseAPDU` | **present** | Same. |
| `StatusWord` | **present** | |
| `NFCCardTransport` | **present** | `eidkit-android`. Capabilities from the real link, the timeout, the length guard, the encode and decode, and the typed-failure net. Carries assertion 1 of 3. |
| `CCIDCardTransport` | **present** | `eidkit-android`. Android-only; not on the iOS surface. Frames, sequence numbers, both directions of chaining, the time-extension wait and every status reading are above the seam and under test. |

### §1.2 — the two seams, which are Android-only and are not on the iOS surface

The iOS reader session produced a blocking defect in four consecutive
independent reviews, each fix introducing the next, and was deleted rather than
fixed. Those two facts were one fact: **it kept producing defects because it was
the part no test could execute.** `IsoDep` and a USB CCID reader sit in exactly
that position here and cannot be deleted, so the untestable part is made small
and everything else is put behind a seam.

| Name | Status | What it is |
|---|---|---|
| `NFCLink` | **present** | The whole of what this library asks of a contactless link: four properties the platform already computed, a timeout, and one exchange. Public, so a host with a reader nobody here has heard of gets the stack above it. |
| `IsoDepNFCLink` | **present** | The `IsoDep` adapter. Forwards, and translates three platform exception classes. |
| `CCIDBulkLink` | **present** | Two bulk transfers. That is all a USB CCID reader genuinely needs hardware for. |
| `UsbCCIDBulkLink` | **present** | The `UsbDeviceConnection` adapter, and the walk over a claimed interface for its bulk endpoint pair. **Carries assertion 3 of 3** — raised here as a review question, reviewed, and approved. |
| `CCIDFrame` | **present**, **internal** | The CCID wire format as pure byte work, with every constant citing its clause of the USB CCID specification. Checked against a hand-written oracle rather than against itself. |

**The measure that matters: eighty lines of code below the two seams, and four
hundred and sixty-five above them, all of the latter executed by seventy-eight
JVM tests.** The device list on each transport says what is left — six lines for
NFC, four for CCID — and none of it is a decision.

### §1.1 — the thread-safety contract

| Obligation | Status |
|---|---|
| `CardTransport` / `CardTransportWrapper` state the obligation in KDoc, in the contract's own words | **present** |
| **overlap is REFUSED, not undefined** | **present.** The contract used to read "`transceive` … is NOT required to be correct when two calls OVERLAP. Overlap is refused one layer up, by `CardConnection`." That is no longer the position on either platform. A conformer holding state a second concurrent call would corrupt refuses that call itself, with `TransportError.SessionAlreadyInProgress` — the same value `DirectCardConnection` raises. `NFCCardTransport` and `SecureMessagingWrapper` both do; the four pure decorators hold nothing to corrupt and forward. The reason it moved: each type's constructor and `transceive` are public, so a host may build one and never put a `CardConnection` near it, and an assertion may not rest on a collaborator the caller can decline to use. Pinned by `NFCCardTransportTest` against `FakeNFCLink` and by `TransportWrapperTest` — **and this platform can prove BOTH, where the twin can prove only the wrapper**, because CoreNFC's tag protocol has no constructible conformer |
| four pure decorators own nothing but `base` | **present** |
| `RecordingWrapper` guards its mutation and returns a snapshot | **present**, pinned by `ThreadSafetyContractTest` — the snapshot by construction and the GUARD under contention |
| `ReplayTransport` claims and advances its cursor as one step | **present**, pinned under contention. Removing either guard fails exactly the test that names it |
| `SecureMessagingWrapper` reads and writes its one mutable field only under its lock, at all four sites | **present** |
| `SecureMessaging` does NOT claim shareability | **present** (a refusal, so it is present by being absent). Its keys and counter are copied in; `sendSequenceCounter` is copied out. |
| `DirectCardConnection` refuses overlap; `statuses` is a snapshot | **present**, pinned by `ThreadSafetyContractTest` |
| **a DELEGATING `CardConnection` keeps the refusal** | **present**, pinned by `ThreadSafetyContractTest`. `report` only appends, so `statuses` is an after-the-fact snapshot and a host wanting LIVE progress must implement `CardConnection` itself and FORWARD `withTransport` to a `DirectCardConnection` it owns. A wrapper that holds its own transport and calls `body(transport)` directly has deleted `SessionAlreadyInProgress` — the refusal that lets `transceive` decline to be reentrant — and nothing that runs one operation at a time will notice. The first host written against the twin had to derive this pattern unaided; both documents now carry the wrapper and both suites compile it |
| `EIDReader` publishable with nothing asserted | **present** |
| `CardSession`, `StepInterpreter`, `PACEHandler`, `SecureMessaging` NOT publishable | **present** (stated in KDoc on each) |
| **`OperationContext` — SAFE TO HAND OFF, NEVER SAFE TO SHARE** | **present**, stated in KDoc on the type and pinned by `ThreadSafetyContractTest` and `CeremonyTest`. **THIS ROW IS NOT A MIRROR OF THE TWIN'S AND MUST NOT BE WRITTEN AS ONE.** On iOS `OperationContext` is `Sendable`, CHECKED, because all six stored properties are value types that already conformed; a crossing there is a COPY and the host observes none of the operation's writes. Here it is a MUTABLE CLASS — `storage`, `origins`, `answers` and `currentStepAttribution`, none guarded — so a crossing hands over a REFERENCE and the promise is narrower. What it is: constructing on one thread and using on another is safe when the hand-off carries a happens-before edge, which every ordinary one does (a coroutine start, `withContext`, `await`, an executor submit, `Thread.start`/`join`). What it is not: two threads on one instance at once, which no edge fixes. `ThreadSafetyContractTest` pins exactly that pair — `anOperationContextBuiltOnOneThreadIsFullyVisibleOnAnother` (the edge carries the values, the stamps and the key type) and `aContextSeededOnOneDispatcherCarriesItsOutputsBack` (one object, not two: the class semantics a porting host has to know). **THE OBLIGATION THIS PLATFORM COULD NOT ENFORCE IS GONE, CLOSED BY CONSTRUCTION RATHER THAN BY INSTRUCTION.** This row used to warn that `EIDReader.run` takes a context the HOST built, that the host kept a reference to the very object the interpreter wrote into, and that reading it from another thread while `run` was suspended was a genuine data race — "read it after `run` returns; the return is the edge". That race no longer exists to warn about: `run` takes an internal `snapshot()` of the caller's context — after the two load-time refusals, before the connection — works only on the copy, and RETURNS it, carrying the values, the key type, the signing digest, the PROVENANCE MAP and the `keptCardAnswers` LEDGER, which is what keeps the runtime signing refusals working off the returned object. The caller's object is never written. `CeremonyTest` pins all three halves: the returned context is not the one that went in, the caller's holds exactly what it was seeded with and an empty ledger, and `signatureThisLibraryCanVouchFor` still vouches off the return value. **SO THE TWO `run` SIGNATURES NOW DIVERGE, DELIBERATELY, AND MUST NOT BE RECONCILED.** The twin's `run` takes `context: inout OperationContext` on a `Sendable` VALUE — Swift's exclusivity checking makes a concurrent access impossible to COMPILE, and the caller's own variable holds the results when the call returns — where this platform's `run` RETURNS the copy, because Kotlin has no exclusivity checking and a class parameter is a shared reference. **What is mirrored is the GUARANTEE, and it is identical**: the interpreter never leaves a host-visible object in a partial state, so a concurrent read of one is impossible on both platforms. Matching the SHAPES — handing Kotlin back the twin's write-into-the-argument — would reintroduce the data race this platform has no annotation for. The divergence is recorded on both `run` declarations, in the twin's §1.1 and §6, and in `war-council.yaml` on both sides, so that the tidy-up has to be argued with everywhere it could start. The old KDoc said "NOT publishable", which was stricter than the truth and would have sent a host to build a lock it does not need |
| assertion count is exactly three | **present** — `NFCCardTransport` (1 of 3), `SecureMessagingWrapper` (2 of 3) and `UsbCCIDBulkLink` (3 of 3). `CCIDCardTransport` adds none: it holds no platform handle at all, only a `CCIDBulkLink` and an `AtomicInteger`, and both transports assert by reflection that they have no mutable field. **The third was RAISED on `UsbCCIDBulkLink` as a review question rather than added unilaterally, and has since been reviewed and APPROVED** — see §1.1a below for the ruling and where the argument lives. Pinned by `ThreadSafetyAssertionCountTest`, which names all three and fails if a fourth type acquires one |

### §1.3 — a transcript never carries a credential, and PROVENANCE decides

`RecordingWrapper` sits ABOVE `SecureMessagingWrapper`, which is what makes a
transcript replayable and is also what exposes it. The data field of a command
that carries a credential is BLANKED before the entry is built; header,
parameters and LENGTH survive.

**IT WAS A DENYLIST OF THREE INSTRUCTION BYTES — THE LAST ONE IN EITHER
REPOSITORY, AND THE SHAPE THIS PROJECT'S LAW FORBIDS.** It was also wrong three
ways: it MISSED what the profile can do (a `$pin` in a `pso`, an `mse` or a
`generalAuthenticate` step is three instructions none of which was listed); it
MISSED what the standard does (ISO 7816-4 gives VERIFY a second instruction byte
and the list named one); and it OVER-REDACTED (any command sharing a listed byte
lost its body whether or not it carried a password).

**REDACTION IS BY PROVENANCE**, and the layers that KNOW say so:
`CardSession.verify` and `CardSession.changeReferenceData` know BY CONSTRUCTION —
the argument they are handed IS the verification data and IS the reference data —
and register it before the command is built, which covers a host driving a
session directly. `StepInterpreter` registers every context value found under a
credential name, taking the UNION of `ContextKey.credentialBearing` (`can`,
`pin`, `puk`, `newPin`, mirrored) and the PROFILE'S OWN credential names, because
`verify` and `pace` look their password up under a name the profile chooses.

`RecordingWrapper.redactValue` is public on both platforms: the seam for the case
the library cannot see.

**THE MATCH IS "CARRIES", NOT "EQUALS".** `generalAuthenticate` wraps the
profile's value in the standard's own template before sending, so the data field
is not the password — it contains it. Both suites assert this on the real step.

**WHAT IT COSTS, RECORDED RATHER THAN LEFT TO BE FOUND.** The recorder HOLDS the
credential octets for the life of the session. Bounded: the same octets are
already in the `OperationContext` and in the `CommandAPDU` about to be sent, the
set is session-scoped and under the lock that already guarded the entries,
`reset()` clears it WITH the transcript, and nothing hands it back. A provenance
flag threaded through every command-building method was the alternative and was
rejected: a flag is a thing a new call site can forget.

### §1.1a — the third assertion: the ruling, and where the argument lives

**AND ASSERTION 2 OF 3 WAS UNSOUND UNTIL THIS WEEK, INSIDE THE CHANGE THAT MADE
IT.** `SecureMessagingWrapper`'s exclusion is per WRAPPER; the state it protects,
the send sequence counter, lived in a `SecureMessaging` the wrapper did not own.
`install` was public and took an externally supplied reference, and on THIS
PLATFORM ONLY `PACEHandler.doPACE` additionally RETURNED the object it had just
installed — with a KDoc saying that was so "a caller, or a test, can hold the
thing that was installed". So one `SecureMessaging` could reach two wrappers, each
passing its own flag, both then mutating one counter.

**THE STATE IS NOW UNSHAREABLE.** `install(algorithm, ksenc, ksmac, ssc)` takes
key material and the wrapper CONSTRUCTS the object it owns, keeping the only
reference; `PACEChannel.installSecureMessaging` takes the same four; `doPACE`
returns nothing, matching the twin. The other answer — put the exclusion inside
`SecureMessaging` — cannot work, because the unit that must be exclusive is
protect → send → unprotect, a span that suspends on a card and that
`SecureMessaging` never sees; a lock inside it would make each half atomic and
still let two exchanges interleave, which is memory-safe and protocol-dead and is
the very outcome §1.1 gives as the reason `SecureMessaging` must not claim
shareability. Both suites assert two wrappers built from one set of keys emit
BYTE-IDENTICAL first protected commands.

**RAISED, THEN REVIEWED, THEN APPROVED — and that order is the point.** A
previous revision of this document ended the row above with *"a reviewer should
decide whether that counts as a third assertion. This repository has not decided
it."* It has now been decided: **yes.** `UsbCCIDBulkLink` carries assertion 3 of
3, and the argument is written beside the code, in the same shape as the other
two, in the KDoc on that class.

**The reason is not a new licence — it is the same reason the other two rest
on**, and it was approved for that reason and no other:

1. **`UsbDeviceConnection` has no documented thread safety**, exactly as
   `IsoDep` has none and `NFCISO7816Tag` on the twin has none. That is a
   platform fact, not a choice this library made and not a standard it lowered.
   No supported call returns a handle with a stated guarantee.
2. **The seam confines it.** `UsbCCIDBulkLink` holds three `val`s and nothing
   else, so the asserted surface is twenty lines. `CCIDCardTransport` above it
   holds no platform handle and makes no claim — it holds a `CCIDBulkLink`,
   which in a test is a plain object.
3. **One owner at a time — AND THIS IS THE ONE CLAIM OF THE THREE THAT IS NOT
   OWNED BY THE TYPE THAT MAKES IT.** It is recorded here as an OPEN ITEM
   rather than as settled, because the other two assertions stopped resting on
   `DirectCardConnection` in the same pass and this one did not. What it rests
   on today: `DirectCardConnection` refusing a concurrent `withTransport`, plus
   `CCIDCardTransport` sequencing frames through an `AtomicInteger` and
   matching every answer against the sequence number it sent — so two
   interleaved exchanges produce a named `TransportError.ProtocolViolation`
   rather than a wrong answer. **That is failing DIFFERENTLY, and failing
   differently is not being safe.** The refusal below it is load-bearing and
   has been shown to be: the twin's ceremony suite planted mutations that only
   a single-owner channel survives — a second PACE run whose keys never replace
   the first, a send-sequence counter that does not advance, and one
   instruction slipping past the established channel — and every one was
   caught.

   **Why the same treatment was NOT simply applied here, on reading the code.**
   The other two are `CardTransport`s whose `transceive` IS one exchange, so
   the unit each can claim is exactly the unit that must not overlap.
   `UsbCCIDBulkLink` is a bulk-transfer seam — `write` and `read` — and one
   APDU exchange is many of those: chained command blocks, chained response
   blocks, and time extensions. A busy flag on those two methods would refuse
   two SIMULTANEOUS transfers while still permitting two interleaved
   EXCHANGES — thread A writes, thread B writes, and A reads B's answer — which
   is the failure that already exists. It would read exactly like the other two
   and guarantee strictly less, which is the shape of record this project's
   whole history is about. **The exchange-level claim belongs on
   `CCIDCardTransport.transceive`**, which is the type whose method is one
   exchange, and putting it there is a code change with its own review rather
   than a documentation edit. `ThreadSafetyAssertionCountTest` also pins
   `UsbCCIDBulkLink` at three `val`s and no mutable field, in its own words
   because *"a fourth field, or a mutable one, is a different class from the
   one that was reviewed"* — the twenty-line confined seam IS claim 2 — so a
   lock and a flag added here would fail that test and would spend claim 2 to
   buy a weaker version of claim 3.

**The counts, per repository, because they differ and both are stated:**

| Repository | Assertions | Which |
|---|---|---|
| `eidkit-android` | **three** | `NFCCardTransport`, `SecureMessagingWrapper`, `UsbCCIDBulkLink` |
| `eidkit-ios` | **two** | `NFCCardTransport`, `SecureMessagingWrapper` |

iOS ships two and not three because it has no CCID transport to carry a third:
CoreNFC is contactless-only and USB CCID is an Android-only capability. **A
FOURTH APPEARING IN EITHER REPOSITORY IS A REVIEW QUESTION, NOT A DETAIL.** The
count exists so that a further assertion cannot quietly become uncounted, and it
moved in both manifests in the same review as the code.

`ByteArray` is the difference this platform has to pay for. Swift's `[UInt8]` is a
value type and copies itself; a `ByteArray` does not, and Kotlin will not stop a
caller writing into one it handed over. Every boundary in this repository copies
in and copies out, and `ThreadSafetyContractTest.byteArraysAreCopiedInAndOut`
pins it.

---

## 2. Card session

| Contract name | Status | Where |
|---|---|---|
| `CardConnection` | **present** | `session/CardConnection.kt` |
| `DirectCardConnection` | **present** | Lock, boolean, snapshot statuses. The whole mechanism. |
| `CardSessionStatus` | **present** — exactly two cases | Pinned by `MirroredNamesTest.cardSessionStatusHasExactlyTwoCases` |
| `CardSession` | **present** | `session/CardSession.kt` — and it satisfies `PACEChannel`, as the twin's does |
| `ChunkedReadPolicy` | **present** | Including `degrade()`, which Android previously lacked (§2.4 row 2) |
| the eleven `CardSession` commands | **present** | `CardSessionTest` holds the chunked read, the status-word precedence and the credential gate |
| the six-type reader-session seam | **deleted** | Not implemented, and must not be |
| the five removed `CardSessionStatus` cases | **deleted** | Not implemented, and must not be |

### §2.1 — three signature differences in this section, and why each is forced

The contract names METHODS, not types, so these are recorded here rather than
there. All three are consequences of `PACEChannel` being an INTERFACE on this
platform where it is a protocol with an ABI on the twin.

1. **`generalAuthenticate` returns `ByteArray`, not `ResponseAPDU`.** It returns
   the dynamic authentication data with its container already unwrapped, which is
   exactly the octets the twin's caller reads — the twin returns a response whose
   body it has REPLACED with them. `PACEChannel` on this platform declares that
   return type, `CardSession` satisfies it, and Kotlin has no covariant-return
   escape that would let one method answer both shapes. The step interpreter
   stores the same octets either way.
2. **`setAuthenticationTemplate` returns `Unit`, not `ResponseAPDU`.** Same
   cause; no caller on either platform reads the response.
3. **`setAuthenticationTemplate` takes `domainId: Int?`.** The twin's `PACEInfo`
   defaults a domain parameter identifier and so passes a non-optional one; this
   platform's `PACEInfo.getDomainId()` reports absence as null, and the data
   object is OMITTED when the card advertised none. Sending an invented
   identifier would be this library making up a value it was never told.

### §2.2 — one place this platform is STRICTER than the twin

`readBinary`'s offset guard. The twin renders the file offset through a
hexadecimal helper and then asks whether it produced at least two octets, which
it always does — so the guard cannot fire, and a file larger than two octets can
address would have its offset silently truncated to the high pair. This platform
compares the offset against what P1 and P2 can express, so the check the twin
intended actually happens. The error type and its wording are the twin's.

---

## 3. Errors

| Contract name | Status | Note |
|---|---|---|
| `CardError` — all 27 cases | **present** | `openSSL` is `BouncyCastle` here, the one legitimate difference |
| `TransportError` — all 12 cases | **present** | **Plus one ANDROID-ONLY thirteenth, `ProtocolViolation(reason)`** — see §3.1 below. The twin must NOT mirror it. Pinned by `MirroredNamesTest.transportErrorIsTheTwinsTwelveCasesPlusOneAndroidOnlyCase` |
| `ProfileError` — all 13 cases | **present** | The thirteenth is `NoWriteStepToGuard(operation)`, added on both platforms in one review with the pre-write seam — see §6.3 |
| `PACEStep` — all 6 cases | **present** | |
| the typed-throws map | **present, as KDoc `@throws`** | The fifth platform difference, and the only one that cannot be made to disappear |
| `EIDReader` throws three types, documented as such | **present** | Stated on `EIDReader`, in the contract's own words |

Swift models these as enums; Kotlin models each as a sealed class whose subtypes
carry the same names in `UpperCamelCase`, and each extends `Exception` because
that is how a Kotlin caller receives a failure.

### §3.1 — `TransportError.ProtocolViolation(reason)`: ANDROID-ONLY, ON PURPOSE

**This is the ONE case in the taxonomy that exists on one platform and not the
other, and it is recorded here and in the twin's §3 so that it can never be read
as drift.** It is a platform-specific case with a platform reason, not a name
somebody forgot to mirror.

**Why it exists here.** `TransportError.CommunicationFailed` carries no reason,
so nine distinct CCID protocol violations — a wrong message type, a wrong
sequence number, a wrong slot, a declared length this link cannot carry, a reader
that contradicts its own declared length, a response chain that never ends, a
wait that never ends, a partial command the reader never asked the rest of, and a
reserved command status — all reached the caller as one reasonless value. **A
host could not tell "this reader is broken" from "the cable fell out."** Each
site now names what the reader did.

**Why the twin does not get it, and must not.** USB CCID is an Android-only
capability (§8, and war-council.yaml on both sides), and CCID is a framing
protocol *this library speaks*: `CCIDCardTransport` reads message types, sequence
numbers, slots, declared lengths and chain parameters off the wire, so it can
catch the reader contradicting the specification and say which field disagreed.
**iOS has no equivalent site.** `NFCISO7816Tag.sendCommand` returns a decoded
`(Data, UInt8, UInt8)`; the ISO 14443-4 block framing, the block-number
sequencing, the chaining and the waiting-time extension all happen below a closed
CoreNFC API, so no iOS code inspects a frame and nothing there can catch a link
contradicting one. When that framing IS violated on iOS, CoreNFC reports an
opaque `NFCReaderError` code with nothing to fill a reason in from — which is
`CommunicationFailed`, correctly. **Adding the case there would be a case a host
can switch over and never receive**, which is what the five deleted
`CardSessionStatus` cases were (§2.2), and this project deleted those rather than
keep a promise it does not keep.

**Where the line falls, because the two cases must not blur.** A failure is a
`ProtocolViolation` when the transport has READ what the reader said and found
the reader's own stated protocol contradicted. It stays `CommunicationFailed`
when the failure is not a statement about anybody's protocol: a bulk endpoint
that stops making progress (the cable), a refusal the reader reported correctly
through the protocol and did not explain as a missing card, and an exception
raised below the seam. `CCIDProtocolViolationTest` asserts both halves, and
asserts that the nine reasons are nine DIFFERENT sentences — a suite that checked
only the type would pass against nine sites that all said nothing, which is the
state this replaced.

**`reason` is diagnostics and NEVER control flow.** Nothing in this library
branches on it and nothing above it may. That is the `errMsg == "..."` pattern
both predecessors used, which war-council.yaml forbids under "Typed errors only".
It carries CCID facts and never card facts; every value it interpolates came off
the wire at run time.

---

## 4. Profile

| Contract name | Status |
|---|---|
| `CardProfile` and all ten members | **present** |
| `CardProfileLoader.load(data)` | **present** |
| `CardProfileLoader.load(stream)` | **present** — divergence 2, the assets-are-streams one. A stream that fails MID-READ raises its own `IOException`, unwrapped and by identity; a stream that merely ENDS early is a `ProfileError`, because that is a fact about the profile |
| `CardProfileLoader.template()` | **present** — resource path AND file digest pinned by `SharedArtefactParityTest` |
| `CardProfileLoader.templateCardIdentifier` | **present** — the string a host compares against to refuse the shipped template; see §4.1 |
| `ProfileFile`, `ProfileCredential`, `ProfileKey`, `ProfileKeySlot`, `ProfileOperation`, `ProfileStep` | **present** — constructors now `internal`, matching the twin. See §4.4 |
| `CardProfile` constructor | **`private`, with an `internal` `CardProfile.of` beside it.** NOT a mirror of the twin's keyword and deliberately so — see §4.4 |
| `CardMutation` | **present** — `none`, `writes`, `profileDecided`, `hostDefined`. See §4.3 |
| `ProfileStepKind.mayMutateCard` | **present** — the predicate the preamble refusal and the barrier both read. See §4.3 |
| `StandardOperation.libraryVouchesNothingIsWritten` | **present** — `signChallenge`, `readCertificateChain`. See §4.2 |
| `ProfileRefusals` | **internal on both platforms**, never API. The load-time refusals that are about what an operation DOES rather than about whether the profile is well formed |
| `ProfileValue`, `RuntimeValue`, `OperationContext`, `NativeOperation` | **present** |
| `PreWriteCheck` | **present** — a `fun interface` here, a `typealias` on the twin, which is the same shape each language spells its own way. See §6.3 |
| `ProfileStepKind.writesToCard` | **present** — true for exactly one kind on both platforms, pinned by `MirroredNamesTest.theWritingStepKindIsTheSameOneOnBothPlatforms`. Now DERIVED from `mutation`, so the two cannot drift; meaning and membership unchanged |
| `ProfileStepKind`, `FileSelectionMode`, `CredentialKind`, `CardKeyType` | **present** — wire values pinned by `MirroredNamesTest` |
| `StatusWordPattern` | **present** |
| `StatusWordMapping` | **present** |
| `StatusWordTable` | **present** — `includeISODefaults = false` builds a table that knows ONLY what it was given |
| `StepInterpreter` | **present** — `run` dispatches every step kind; the card-touching ones reach `CardSession` stubs |
| `JSONCursor`, `JSONValue` | **present** — **internal on both platforms**, never API. This platform also owns the PARSER: `eidkit-core` may not import `android.*`, so `org.json` is unavailable and the JDK ships none, so nobody else's hardening applies to it. `JSONParserFuzzTest` covers lone surrogates, OBJECT nesting (a different recursion from the array one) and the `Int` boundary. |

`CardKeyType` carries no byte value, and `MirroredNamesTest.cardKeyTypeCarriesNoByteValue`
asserts it by enumerating the type's fields — because the predecessors put the
reference byte in the raw value and then hard-coded one of the two.

### §4.5 — THE RETURN-TIME PROVENANCE CHECK: WHAT THE LOAD CANNOT SEE

**MIRRORED, AND THE TWIN'S §4.5 CARRIES THE FULL ARGUMENT.** `ValueProvenance.kt`
against `ValueProvenance.swift`. Seven origins, identical membership, sealed
subclasses here and enum cases there — the same difference `ProfileError` and
`TransportError` already carry:

| Origin | Produced by |
|---|---|
| `CallerSupplied(name)` | seeded into the context before any step ran |
| `CardFileContents` | a `readBinary` step |
| `ProfileMetadata(name)` | `keys.*` / `credentials.*`, or a literal in the step |
| `LibrarysDigest(of, using)` | the `hashChallenge` native, and nothing else |
| `CardResponse(to, sentBy)` | a `pso` or a `generalAuthenticate` whose answer was kept |
| `HostOperation(name)` | host code writing during a `native` step |
| `Unattributed` | nothing wrote this key |

**WHY IT EXISTS.** §4.2's refusals are correct and are kept. They are also
PREDICTIONS made by reading a profile, and the interpreter has semantics a profile
cannot show: `step.into ?: ContextKey.hashedChallenge` decides the key a step
WRITES rather than the key it DECLARES; dotted-name resolution prefers profile
metadata over the context, so two references a scan sees as one string are two
values; and `pso` P1/P2 are the profile's, so PERFORM SECURITY OPERATION does not
mean "compute a signature". Each of those defeated a correct load-time rule.

**IT IS THE MECHANISM §1.3 ALREADY USES, IN THE OTHER DIRECTION.** Transcript
redaction works because the layer that KNOWS a value is a credential says so.
Here the layer that KNOWS where a value came from says so, and the boundary that
makes a promise reads it back. Not a second idea; the same one, travelling the
other way.

**THE STAMP CANNOT BE FORGED FROM A PROFILE.** It is not inside `RuntimeValue`,
so no octets a profile can arrange for carry one; no step field, schema property
or JSON value spells any subclass; every branch records what it actually did,
including WHICH resolution source answered; and the public `set` — the only write
reachable outside `eidkit-core` — records `HostOperation` inside a `native` step
and `CallerSupplied` outside one.

**THREE PLACES THIS PLATFORM HAD TO DO SOMETHING THE TWIN DID NOT, AND ALL THREE
FOLLOW FROM `OperationContext` BEING A MUTABLE CLASS HERE AND A VALUE THERE.**

  1. `OperationContext.snapshot()` is new and INTERNAL. The pre-write check is
     handed a fresh instance on this platform so that a check observes rather
     than steers (§6.3); it now copies the stamps and the kept answers too, or a
     host would be given a different object on each side. It has since gained a
     second caller: `EIDReader.run` snapshots the caller's context at entry,
     runs against the copy and returns it, so the caller's object is never
     written — the §1.1 `OperationContext` row has the whole of it.
  2. The origins map, the kept-answer ledger and `currentStepAttribution` are
     PRIVATE or INTERNAL fields of a class, where the twin has them as private
     stored properties of a struct. `internal` is enough here for the same reason
     it was NOT enough for `CardProfile`'s constructor (§4.4): these are fields
     read and written only from Kotlin inside this module, never a constructor a
     Java consumer could reach.
  3. `resolve` returns an internal `Resolved` class where the twin returns a
     tuple. Same two members, same order, same values; Kotlin has no tuple with
     named members and a `Pair` would have lost both names.

**WHAT `signChallenge` RETURNS.** The card's answer to a `pso` whose data field
was this library's own digest, taken with the algorithm the CALLER chose, of the
challenge the CALLER supplied — and exactly ONE such answer kept during the
operation. The uniqueness clause is a refusal to guess rather than a claim about
P1/P2. `readCertificateChain` is covered by the same mechanism at one call, and
`signChallenge` applies it to the certificate and chain it carries alongside,
with absence permitted there.

**WHAT A HOST SEES.** `ProfileError.UnprovenReturnValue(key, required, found)`,
mirroring `ProfileError.unprovenReturnValue(key:required:found:)`. Both operands
are SHAPES and never octets. It cannot un-ask the card — by the time it throws,
the card has done whatever the profile told it to — which is exactly why §4.2
stays: the load refusal stops the ceremony being run, and this stops its result
being believed.

**WHAT IT DOES NOT CLAIM**, on either platform: that a signature verifies, or that
P1 and P2 named a signing operation.

**AND NOT WHICH FILE.** A `CardFileContents` stamp says the octets came off a
card file, not off a PARTICULAR one: the profile chooses which `files` entry a
read selects, so a redirected read returns normally with a truthful stamp. What
survives is that the octets were not invented — anything else is stamped
otherwise and refused. Binding a certificate to an expected identity, which is
chain validation, subject matching and revocation, is the host's server's duty.
`docs/CARD-PROFILE.md`, "What a card-file stamp claims, and what your server
still owes", states it for profile authors and says why the library stops there.

`MirroredNamesTest` pins the SEVEN origins as a set and the `summary` strings
byte for byte; the twin pins the same strings in `RuntimeProvenanceTests`, so
neither platform can move one alone. `RuntimeProvenanceTest` is eight tests, every
one executed end to end against `SimulatedCard`, and each carries its own control
— the same attack run through `run(operationNamed, context)`, which makes no
promise, where it must yield the attacker's octets.

### §4.4 — A PROFILE IS OBTAINED BY LOADING ONE, AND BY NOTHING ELSE

**THIS PLATFORM WAS WEAKER AND IS NOT ANY MORE.** `CardProfile` and its six
component types had PUBLIC constructors here and internal ones on the twin. Every
load-time invariant the loader holds — the two refusals in §4.2, the signing
floor, the acyclic `under` check, referential integrity, the schema version — was
therefore bypassable on this side by constructing a profile directly, and every
refusal added made that door worth more.

**MIRRORING THE KEYWORD WOULD HAVE MIRRORED THE APPEARANCE OF THE PROPERTY AND
NOT THE PROPERTY, AND THAT WAS MEASURED RATHER THAN ASSUMED.** Kotlin compiles an
`internal` constructor to a PUBLIC JVM constructor — `javap` on the class file
shows it plainly — so `internal` stops a Kotlin consumer and does nothing
whatever to a Java one, who may write `new CardProfile(...)` and walk past
everything. Swift's `internal` has no such hole. Copying the keyword would have
been exactly the failure rule 1 of this document exists to name.

So `CardProfile`'s primary constructor is `private` and `CardProfile.of` is the
`internal` way in. The compiler's synthetic access bridge is `ACC_SYNTHETIC` and
`javac` refuses to reference a synthetic member, so the door is shut in both
languages at source level, which is what the twin actually guarantees.

**THE OTHER SIX GET `internal constructor` AND NOT THE PRIVATE TREATMENT**, and
that is proportion rather than fatigue: none of them can be handed to
`EIDReader`. The only thing that can is a `CardProfile`, and it cannot be
assembled at all.

**`CardProfile.of` IS NOT API AND IS NOT MIRRORED.** It exists only because
Kotlin needed it; the twin has no equivalent and must not grow one.

`ProfileVisibilityTest` asserts this against the CLASS FILE rather than the
source, because no test that read the source could have told `internal` from
`private` — which is the whole point.

### §4.3 — `CardMutation`: WHAT THE LIBRARY KNOWS, AND WHO KNOWS THE REST

Entries, identical on both platforms: `none`, `writes`, `profileDecided`,
`hostDefined`. Reached as `ProfileStepKind.mutation`.

**IT WAS A `Boolean` CALLED `writesToCard`, AND A `Boolean` HAS NO SPELLING FOR
"I CANNOT KNOW".** So `false` was returned where the library meant "not
decidable", and `false` is what a pre-write barrier and a load-time refusal both
read as "this step leaves the card as it found it". The KDoc claimed every kind
other than `changeReferenceData` "leaves the card as it found it", which is not
true of `mse` — MANAGE SECURITY ENVIRONMENT has modes that act on what the card
stores, and the mode is chosen by a P1 the PROFILE supplies — nor of `pso`.

That is the same assertion `CardSessionStatus` refuses to make one layer up
(§2.2), in its own words, because operations are named by the PROFILE. The
refusal is now made one layer down as well.

Each entry names an OWNER rather than a degree of confidence. Two derived
predicates, both mirrored: `writesToCard` (`mutation == writes`, membership
unchanged, what §4.2's convenience refusal reads) and `mayMutateCard` (`writes`
OR `profileDecided`; `native` excluded by OWNERSHIP — what §4.2's preamble
refusal reads, and what decides whether a barrier is offered and where it fires).

**WHAT A WRITE MEANS, AND WHAT IT EXCLUDES.** A step writes when the command it
sends EXISTS IN ORDER TO alter data the card keeps after the session ends, and
the library can determine that from the step kind alone. It excludes RETRY
COUNTERS — `verify` consumes an attempt and so does PACE — because `writes` is
the barrier's trigger and the barrier's content is a snapshot of what the card
RETURNED: a barrier before the credential step is handed an empty snapshot, which
is `NoWriteStepToGuard` in a costume, and PACE runs in EVERY operation, so
counting it would make the barrier mean nothing. It excludes VOLATILE SESSION
STATE, which does not outlive the session.

### §4.2 — THE LOAD-TIME REFUSALS ABOUT WHAT AN OPERATION DOES

**Present on both platforms, in `ProfileRefusals`, and no new error case was
invented for any of them:** all three throw `ProfileError.InvalidValue` naming
the operation, the step index and the field.

**THIS SECTION USED TO DESCRIBE ONE REFUSAL AND NOW DESCRIBES THREE.** It read
"a profile whose `establishSession` writes is refused at load", and that check
inspected one key and one predicate. Both were too narrow.

**One — the preamble may contain no `mayMutateCard` step.** It used to be
`writesToCard`, and only `changeReferenceData` was one, so an `establishSession`
consisting of a MANAGE SECURITY ENVIRONMENT step passed the check while the
check's own claim — "the preamble leaves the card as it found it" — was false in
the check's own file, for a step list run before every operation.

**AND THE CLAIM ON IT USED TO OVERSTATE THE CHECK.** Both files said the preamble
"must be provably inert" and "must contain nothing this library cannot vouch
for", while a `native` step is permitted there and has to be — the preamble IS
`parseCardAccess` and `pace`, and host code is precisely what the library cannot
vouch for. The wording now says what the check does: no step this library can see
a mutation in, with the host's own code the stated exception. No behaviour moved;
the claim moved to meet the code.

**Two — `signChallenge` and `readCertificateChain` may contain no `writesToCard`
step.** Named `StandardOperation.libraryVouchesNothingIsWritten` on both sides.
The library ran both with `beforeWriting = null` and asserted in a comment that
they were harmless. A profile that put the card's PIN-replacing step into
`signChallenge` replaced the PIN inside a call made in order to sign, with no
seam any host could reach. The narrower predicate is deliberate: signing needs
`mse` and `pso`, so refusing those would refuse every real signing profile — for
those the library stops asserting and gives the seam (§6.3).

**AND THE LIST IS NOW A TOTAL PARTITION.** `libraryVouchesNothingIsWritten` is
two names written out, standing for "every operation this library runs for a
caller while stating it does not write". Nothing connected the two, so a sixth
standard operation with a convenience method and no `beforeWriting` would simply
not be in the list — the same shape as the defect this whole section answers,
which was a check that inspected one key. Both suites now partition
`StandardOperation.all` across the three tiers and assert the partition TOTAL and
pairwise disjoint, so a sixth fails until somebody states which tier it is in.

**Three — the signing floor, and it binds the OUTPUT.** `SigningDigest` fixes
what a caller may ASK for and cannot fix what the card is SENT.

**ITS FIRST VERSION CHECKED THE INSTRUMENT AND NEVER THE OUTPUT, AND THAT IS
WORTH RECORDING BECAUSE IT IS THE SHAPE THIS PROJECT KEEPS REPEATING.** Its four
conditions established "there is a hash step, and every `pso` sends its key".
None named `ContextKey.signedChallenge` — the key `EIDReader.signChallenge` reads
its return value out of — so none could say anything about the value a host is
handed. Three profiles satisfied all four in full and LOADED on both platforms:

  1. **Order-blind.** The overwrite scan started after the hash step and the
     `pso` scan had no notion of position, so `readBinary into: hashedChallenge`
     first, `pso data: $hashedChallenge into: signedChallenge` next and `native
     hashChallenge` last passed. The card signed CARD-FILE BYTES.
  2. **No `pso` at all**, which makes a rule quantified over `pso` steps vacuous.
     `generalAuthenticate data: $pin into: signedChallenge` had the card compute
     over the HOLDER'S PIN and the host received it as its signature.
  3. **No card operation at all.** `readBinary into: signedChallenge`.

`StepInterpreter` lets `generalAuthenticate`, `pso` and `readBinary` all write
`into` on both platforms, so the key the convenience METHOD reads back can be
filled by any of them. A rule that never mentions that key cannot bind it.

**Five conditions now**, and the fifth is the one about the caller's value:

  1. the operation contains a `hashChallenge` native step;
  2. that step hashes the CHALLENGE;
  3. **no other step ANYWHERE IN THE LIST** writes the key it produced — before
     the hash step as well as after it, because a write before the hash is what
     the signing command actually reads when the hash runs late;
  4. every `pso` step sends exactly that key, by reference;
  5. **the steps that write `signedChallenge` are `pso` steps that send that key
     and stand after the hash step, and there is at least one of them.** A
     `signChallenge` that hashes and returns nothing is refused at load rather
     than at the card.

Four and five overlap on purpose. Four is about every signing command in the
list; five is about the one value the caller is handed. Neither implies the
other, and the property holds only while both are true.

**It does not follow the profile everywhere** — an operation of the profile's own
naming makes no such promise and gets no such check. **And it does not say which
PSO operation is asked for**: P1 and P2 come from the profile and neither
platform reads meaning into a card's parameter bytes.

**Why at load rather than at run time.** Decidable from the profile alone,
testable with no card present, impossible to forget at a call site, and it names
the fault rather than a symptom. For the preamble specifically, running it under
the barrier was the alternative and is worse: the barrier's content is a snapshot
of what the card returned so far, and before session establishment that snapshot
is empty — the check would be handed nothing and would have to say yes.

**The limit, stated rather than hidden.** `native` is covered by none of the
MUTATION refusals, on either platform: it is code the HOST registered under a
name the HOST wrote into its own profile. That is `CardMutation.hostDefined`, a
boundary of ownership. **It may not write `signedChallenge`**, which is not a
retreat from that boundary: the library makes no claim about what host code DOES,
and does claim that what `signChallenge` returns came off the card as a
signature.

`HostileProfileTest` is thirteen tests; the new `SignedValueProvenanceTest` is
eight more, carrying the three evasions in the shape they were executed in. Every
hostile profile is built by RENAMING OR MOVING what the fixture already declares
— so no file spells a command parameter. The twin's `HostileProfileTests` and
`SignedValueProvenanceTests` mirror them test for test.

**AND THE PROPERTY, WHICH NEITHER SUITE HAD.** Neither contained a single
ordering assertion: they tested the four conditions as written rather than the
property those conditions stand for, which is why a rule with no notion of
position passed them. Both platforms now load ALL 720 ORDERINGS of the fixture's
own signing steps and assert the biconditional — accepted exactly when the hash
precedes the signing command — and both then model the interpreter's DATAFLOW, so
"the card signed our digest of the caller's challenge" is written once, as
itself, and asserted against every profile the loader accepts. The model is a
walk over the step list rather than a copy of the checks, so it cannot agree with
them by construction. Only the implication is asserted, not the converse: the
loader is stricter than the property in one place on purpose.

`Fixtures` gains structural step editing on Android, because `mutating` is
textual and cannot reorder a list; the twin reaches the same place through
`JSONSerialization` in `HostileProfile`. `refusedPath` is shared by both suites
on each platform.

### §4.1 — THE SHIPPED TEMPLATE IS A WORKED EXAMPLE, AND IT USED TO BE EMPTY

`template-profile.json` was nine sections with six of them `{}`. It proved the
loader accepted a profile and taught nothing. **It is now a complete worked
example in which every value is invented** — all four selection modes, a file
group, three credentials, both key slots, a wildcard status word and a
card-specific one, and full step lists for the five operations the library looks
for. `docs/CARD-PROFILE.md` explains it field by field, because JSON has nowhere
to put a comment.

Three SHARED ARTEFACTS now, not two: the schema, the template and
`docs/CARD-PROFILE.md`. All three are byte-identical to the eidkit-ios copies and
all three are pinned by SHA-256 in `SharedArtefactParityTest`. All three digests
moved in one review, which is the shape that test exists to force.

**`CardProfile.isTemplate` IS STILL ABOUT EMPTINESS AND IS THEREFORE FALSE FOR
IT.** While the shipped file was empty, "does this describe nothing?" and "is
this the shipped example?" had the same answer and one property served both. They
have come apart. The second question is
`cardIdentifier == CardProfileLoader.templateCardIdentifier` — the literal string
`template` — and **that is the property that replaces the inertness the empty
template used to give for free.** A host is instructed, in the README and in
`docs/CARD-PROFILE.md`, to check it at start-up and refuse. The library does not
enforce it, for the same reason it enforces nothing else about a profile: the
profile is the host's.

**ONE PRE-EXISTING MIRROR DIFFERENCE IS RECORDED HERE RATHER THAN CHANGED.**
This platform's `isTemplate` also requires `keys` to be empty and the twin's does
not. Both are false for the shipped template and both are true for a wholly empty
profile, so nothing in either repository turns on it — but a profile carrying key
slots and nothing else is a template on iOS and not here. Reconciling it is a
two-repository change to a public property and belongs in its own review.

`SharedArtefactParityTest.theTemplateDescribesNoCard` USED TO REQUIRE EVERY
SECTION TO BE `{}` and has been inverted, deliberately, to
`theTemplateNamesItselfAndDescribesNoRealCard`. What replaces it is not weaker:
three controls stand where one did — the SHA-256 pin, which cannot be argued
with; `tools/no-card-constants.sh`, which scans the file tracked and untracked
and forbids the SHAPE of card knowledge, so every value in the template is named
in `tools/constants-allowlist.txt` by exact path and exact value with a written
reason; and the test itself, which now asserts the positive property the file
must have.

---

## 5. Protocol engines

**NOTHING IN THIS SECTION IS A STUB.** This paragraph used to read *"Everything
in this section is a stub, and everything in it is a later mission with its own
byte-parity harness"*, and it was true when it was written and has been false
since the crypto waves landed — the table immediately below it says **present**
on every row, which is how a stale line survives: nobody reads the sentence
above a table that contradicts it. What each row is actually proved against is
recorded after the table, and it is not byte-parity against the predecessor.

| Contract name | Status |
|---|---|
| `PACEHandler` (`doPACE`, `hashChallenge`) | **present** — the four steps of TR-03110-3 §3.2. `hashChallenge` takes a REQUIRED `digest: SigningDigest`; the one-argument form does not exist on either platform. `doPACE` refuses any mapping but Generic before MSE:Set AT — see the PACE-CAM note below |
| `SigningDigest` | **present** — `sha256`, `sha384`, `sha512`, `default` = `sha256`, and **no `sha1` entry**. Mirrors the twin entry for entry. `specName` and `hashAlgorithm` are constructor properties here; the twin keeps `hashAlgorithm` internal, which is a visibility difference and not a name one |
| `PACEChannel` (all three members) | **present** — an interface with no body to port, and `CardSession` satisfies it |
| `PACEInfo` and its `getX()` accessors | **present** — divergence 3, the accessors are kept |
| `PACEPrivateKeySource` | **present**, **internal** — the two values §3.2.2 and §3.2.3 require to be random. Default is the CSPRNG; using it logs by role and never by value |
| `PACEMappingType`, `HashAlgorithm`, `SecureMessagingAlgorithm` | **present** |
| `SecurityInfo` | **present** — the published PACE object identifier tree |
| `CardAccess` | **present** — splits the container by hand, decodes each element with BouncyCastle. Has NOT grown an `ASN1Item` equivalent and must not |
| `SecureMessaging` (`protect`, `unprotect`) | **present** — checked against the published ICAO Appendix D transcript in both directions |
| `SecureMessagingSessionKeyGenerator` and its `Mode` | **present** |
| `constantTimeEquals` | **present** — `MessageDigest.isEqual`, and it now has its two callers |
| finite-field PACE | **deliberately out of scope**, declared in KDoc on `PACEHandler` |

Everything in this section is checked against `Fixtures/spec-known-answer-vectors.json`,
the published known-answer corpus, held byte-identical to the eidkit-ios copy
and pinned by SHA-256 in `SpecVectorCorpusTest`.

**Three return types differ from the twin, and each is recorded here rather than
in the contract, because the contract names methods and not types:**

1. `SecureMessagingSessionKeyGenerator.deriveKey` returns `ByteArray`, not
   `SecretKey`. Every consumer is a byte-level primitive; a `SecretKeySpec` needs
   a JCE algorithm-name string, which is the coupling the twin's defect 8 is
   about; and a `SecretKey` implies a provider-managed key object, which this is
   not. The octets are identical to the twin's.
2. `PACEInfo.getParameterSpec()` returns `String`, not `Any`. The twin returns an
   OpenSSL NID and the Kotlin equivalent of a NID is the curve's standard NAME.
   `Any` would have forced a cast to a BouncyCastle type, and no BouncyCastle type
   may appear in this library's signatures.
3. `PACEInfo.createMappingKey()` keeps `Any`, which IS the Kotlin spelling of the
   twin's `OpaquePointer`: an opaque handle a caller passes back and never looks
   inside. There is no `getVersion()` method — the public `version` property
   already compiles to that JVM getter, and declaring both is a platform clash.

`constantTimeEquals` was written before anything used it, on purpose: the open
item in the contract's §5 was that the predecessor's `checkMac` compared with
`ByteArray.contentEquals`. **It now has both its callers** — the DO'8E'
verification in `SecureMessaging.unprotect` and the chip's authentication token in
PACE step 4 — and the open item is closed.

**ONE DIFFERENCE FROM THE TWIN IN THIS SECTION, STATED RATHER THAN HIDDEN.**
Finite-field PACE is refused at the same NAMED step — `keyExchange`, with a reason
naming the real cause — but detected before step 2. iOS implements the
finite-field mapping and refuses two steps later. Implementing a mapping whose
only consumer immediately refuses would be exactly the untested branch on the most
security-sensitive page that the declared boundary exists to avoid. The error a
caller sees is identical.

### PACE-CAM IS REFUSED, NOT PERFORMED — AND THE TWIN HAS NOW JOINED THIS SIDE

`PACEMappingType` keeps all three entries — `gm`, `im`, `cam` — because
EF.CardAccess can announce any of them and the type has to be able to name what
was read. **Only `gm` is run.** `doPACE` throws
`CardError.UnsupportedMappingType` for anything else BEFORE MSE:Set AT, so no
command is ever sent under a protocol whose semantics do not exist in this code.
The twin now does the same, and additionally repeats the rule at its step-2
switch for an interpreter driven straight into that step by its test seam.

**Why CAM had to become a refusal rather than a silent substitution.** Chip
Authentication Mapping performs Generic Mapping in step 2 and differs in step 4,
where the chip returns encrypted chip-authentication data alongside its
authentication token. That object is the whole point of CAM: it is the evidence
that the chip holds a genuine static key pair, and verifying it is the entire
difference between CAM and GM. **Neither library verifies it** — step 4 reads the
chip's public-key object and ignores the chip-authentication one. A CAM card was
therefore run through the Generic Mapping ceremony, secure messaging was
installed, and PACE reported SUCCESS while the one property the card advertised
CAM in order to prove had never been checked. A protocol that is not implemented
must FAIL, not quietly become the weaker one standing next to it.

### `SigningDigest` — WHAT A HOST'S SIGNATURE IS OVER

`hashChallenge` used to DERIVE its digest from the negotiated PACE cipher through
ICAO 9303-11 §9.7.1. That rule is a KEY-DERIVATION rule and is entirely correct
where it lives; it selects SHA-1 for Triple-DES and for AES-128, which is the
commonest configuration in the field. So a qualified signing key was signing a
SHA-1 digest, and the object identifier that chose it came out of EF.CardAccess,
**which is the untrusted peer** — the card chose the digest its own signature
would be checked against. The two are now decoupled: key derivation still follows
§9.7.1 unchanged, and the signing digest is a `SigningDigest` with no `sha1`
entry, **so the floor is the type rather than a check**. A check can be argued
around, worked around by a spelling, or simply not reached; an entry that does
not exist cannot be expressed at all.

**What the signature is over.** The card signs the chosen digest of the **UTF-8
octets of the challenge exactly as the host supplied them**. Nothing is
prepended, this library constructs no DigestInfo, and no encoding is applied to
the challenge first. A verifier must compute the same digest over the same
octets.

**The one signature difference, and it is recorded rather than tidied.** This
platform's `hashChallenge` takes `challenge: ByteArray` where the twin takes a
`String` and converts inside. Kotlin `String` is UTF-16 with a lossy
`toByteArray`, and §1.1's `ByteArray` rule requires the copy this side already
makes, so the conversion is the caller's here. **The octets hashed are
identical.** If either side ever changes WHICH octets it hashes, that is a
cross-repository review.

---

## 6. Operations

| Contract name | Status |
|---|---|
| `EIDReader` and its five methods | **present** |
| `SignedChallenge`, `CertificateChain` | **present**, including the Base64 conveniences |
| `StandardOperation`, `NativeOperationName`, `ContextKey` | **present** — wire strings pinned by `MirroredNamesTest` |
| `StandardNativeOperations` | **present** — WIRING between the interpreter and the engines, not cryptography |

`newPin` on `unblockCard` and `keyType` on `signChallenge` have no defaults. Both
were hard-coded in a predecessor and both are named in the KDoc as such.

```
EIDReader(profile, connection)
    signChallenge(challenge, pin, can, keyType, digest, beforeWriting): SignedChallenge
    changePin(oldPin, newPin, can, beforeWriting)
    unblockCard(puk, newPin, can, beforeWriting)
    readCertificateChain(pin, can, beforeWriting): CertificateChain
    run(operationNamed, context, beforeWriting): OperationContext
```

**`run` RETURNS THE CONTEXT ON THIS PLATFORM AND THE TWIN'S TAKES IT `inout`,
AND THE MISMATCH IS DELIBERATE — do not "fix" it.** `run` snapshots the caller's
context and returns the copy the operation actually ran against; the caller's
object is never written. The full argument — what the guarantee is, why each
language spells it its own way, and why matching the shapes would reintroduce a
data race here — is in the §1.1 `OperationContext` row and in the KDoc on `run`
itself.

**`recordTranscripts` IS GONE FROM THE CONSTRUCTOR ON BOTH PLATFORMS, AND ITS
REMOVAL IS A FIX RATHER THAN A TIDY-UP.** It switched a `RecordingWrapper` into
the chain, and `EIDReader` exposed no accessor for the transcript — so the flag
produced nothing a caller could read, and because the recorder sits ABOVE secure
messaging it captured the PIN and the new PIN in the clear on the way past. It
could only cost; it could not pay. A host that genuinely wants a transcript
builds the card session itself and holds the chain, which is where the recorder
is reachable.

**`digest` ON `signChallenge` IS NEW AND MIRRORED**, defaulting to
`SigningDigest.default`, which is SHA-256. It is a parameter for the same kind of
reason `keyType` is — a decision the caller makes about how the operation runs,
which used to be made for them by the card. §5 has the whole of it, including
what the signature is over.

### §6.3 — `beforeWriting` AND THE `PreWriteCheck` SEAM

**THE GAP IT CLOSES IS A REAL ONE AND IT COST A SECURITY CHECK.** Both
applications this library is extracted from read the certificate off the card,
compared an identifier in it against the signed-in user, and refused to change
the PIN when the two did not match. `changePin` could not express that: it ran a
whole step list and returned nothing until the list was finished. A host
migrating here either DROPPED THE CHECK or rebuilt the operation out of `run`.

```kotlin
public fun interface PreWriteCheck {
    public suspend fun check(context: OperationContext)
}
```

The twin spells it `typealias PreWriteCheck = (OperationContext) async throws -> Void`.
Same shape, each language's own spelling — the same relationship
`NativeOperation` already has across the two.

**Where it fires.** Once, inside the same card session, immediately before the
FIRST step whose kind `writesToCard`. That property is public on both platforms
and is true for exactly one kind, `changeReferenceData`. `verify` is deliberately
not a write — it PRESENTS a password rather than storing one and is the step that
authorises everything after it. `native` is not either, and that is a stated
limit: it is code the host registered and the library cannot see inside it.
`establishSession` never carries the check.

**What it is handed, and why it is the context rather than the certificate.** A
SNAPSHOT of the operation context — every value the steps before the write read
out of the card, under the names the profile's `into` fields gave them. The
certificate is `context[ContextKey.certificate]?.bytesValue`. A parameter typed as
certificate bytes would be right for `changePin` and wrong for the rule: the seam
is ONE rule applied to `changePin`, `unblockCard` and any profile-defined
operation that writes, and only the context is common to all three. **This
platform constructs a fresh `OperationContext` to hand over**, because
`OperationContext` is a mutable class here and a value on the twin; both
platforms therefore give the same guarantee, that a check observes and does not
steer.

**What throwing does.** The write step is NEVER DISPATCHED. Not "the write
fails": the command is never encoded and never reaches the transport. Both suites
COUNT the write instruction on a transport that would have answered one and
assert zero, and assert that a permissive check produces byte-for-byte the same
exchanges as no check at all.

**The caller's error comes back UNCHANGED**, in the caller's own type. That is
the third time this project has made the same ruling — `withTransport`'s body and
`NativeOperation` are already untyped for the reason (§3.1) — so the call sits
outside the `catch (failure: CardError)` the interpreter wraps each step in.
`PreWriteCheckTest.theCallersErrorComesBackUnchanged` asserts object IDENTITY.

**`unblockCard` SHARES THE GAP AND SHARES IT MORE ACUTELY**, which is why it
carries the same parameter. `changePin` at least proves the caller knew the old
PIN. An unblock proves nothing about whose card is against the reader — the PIN
is blocked, so no PIN was presented — and it ends with a PIN of the caller's
choosing stored on it.

**`run` carries it too**, so a profile-defined operation this library has never
heard of gets the check on the same terms as the ones it has.

**`signChallenge` AND `readCertificateChain` NOW CARRY IT TOO, AND THIS ENTRY
USED TO SAY THE OPPOSITE.** It read: "they do NOT carry it, and not by oversight
— neither mutates the card, and both RETURN the certificate they read." That
ASSERTED WHAT A STEP LIST THE PROFILE WRITES DOES, which is the one thing this
library must not do; and returning the certificate afterwards is not the same
offer, because afterwards is after the card has already done what the profile
told it to. A profile that put a write into `signChallenge` reached the card with
no seam any host could touch, because neither method took one.

Half of the old claim is now CHECKED — a known write in either is refused at load
(§4.2). The half that is not decidable, `mse` and `pso`, is this parameter.

**A REFUSAL IS THE RIGHT ANSWER WHEN THERE IS NOTHING TO STOP.** Supplying the
check for a `readCertificateChain` that really is only reads is
`NoWriteStepToGuard`, before the card is reached: the library saying truthfully
that the check would never have fired.

**WHERE IT FIRES, RESTATED.** Before the first step whose `mayMutateCard` is true
(§4.3). The ACCEPTANCE predicate and the FIRING predicate are THE SAME ONE, which
is what makes "accepted" mean "will fire". **Nothing moved for the operations
that already had a barrier**: `changePin` and `unblockCard` reach
`changeReferenceData` through decidably inert steps.

**A host that does not want it pays nothing**: the parameter defaults to `null`.

Supplying it for an operation whose step list writes nothing is
`ProfileError.NoWriteStepToGuard`, raised BEFORE the connection is taken, and
again by `StepInterpreter` before its first step for an interpreter driven
directly. A check that silently never fires is worse than no check at all.

### §6.1 — the contract between a profile and the four convenience methods

The native `pace` step reads its password out of the operation context under
**the credential's own name**, and `signChallenge(pin:)` writes it under
`ContextKey.pin`. A profile whose PACE credential is called something else still
works through `EIDReader.run`, where the caller fills the context itself — but
its PACE step is SKIPPED by the convenience methods, and the operation is then
refused by the credential gate rather than failing on the card. **Both platforms
behave this way and neither enforces it**, which is why it is written down here.
`Fixtures.CEREMONY_CARD` exists to exercise the path that honours it.

### §6.2 — the ceremony has now run end to end, over a transport

`CeremonyTest` drives `EIDReader.signChallenge` against `SimulatedCard`, which
answers `transceive` and runs the CHIP'S HALF of PACE for real — its own random
ephemeral keys, its own mapping, its own session keys, and a refusal of any
terminal whose authentication token does not verify. Secure messaging is
performed from the card's side by `ChipSecureMessaging`, written from ICAO 9303
part 11 §9.8 in the OTHER direction, so it is not the symmetric-agreement shape.

**This is one layer below where the ceremony had ever been exercised on either
platform.** `SpecPACECeremonyReplayTest`, and the twin's, drives `doPACE`
against a `PACEChannel` double: that is the right anchor for the ARITHMETIC and
the ORDER, because it can supply the published private scalars, and it reaches
nothing below `PACEChannel`. The two are complementary and neither replaces the
other. No value in `CeremonyTest` is a published one, and it is evidence about
the WIRING only — the constants gate and the corpus own the rest.

---

## 7. Certificates

| Contract name | Status |
|---|---|
| `CardCertificate` and all twelve members | **present** — the three format decisions, the trailing-bytes check and the negative matrix all have tests |
| `CertificateField` | **present** |
| `OpenSSLUtils`, `OpenSSLError`, `OSSLParameter` | **iOS only** — no counterpart here, and none is wanted |
| `X509Wrapper` | **deleted** — must not be regrown |

The three format decisions (`serialNumber` signed magnitude in uppercase hex,
`notBefore`/`notAfter` as instants, RFC 4514 names with non-ASCII NOT escaped),
the trailing-bytes check and the negative matrix are all stated on the type and
each has its own test. The BouncyCastle-specific hazard — `ASN1InputStream`
leaving trailing data unread — is closed twice over, and a SECOND one was found
during the port: **BouncyCastle's `Certificate` is lazy**, so `getInstance`
accepts a SEQUENCE of the right shape and a corruption deep inside escapes from
`certificate.subject` long after the parse returned. Field extraction happens
inside the guard for that reason.

`fingerprintOf` and `pemOf` are public on the companion and take raw bytes, so a
certificate this reader REFUSES can still be identified and exported. A caller
reporting "the card sent something I cannot read" needs to be able to say which
something.

**THE ONE PLACE THIS WAVE IS WEAKER THAN THE TWIN.** The twin renders
distinguished-name attribute types and algorithm names through OpenSSL's
`OBJ_nid2sn` and `OBJ_nid2ln`. This platform cannot call those and BouncyCastle
spells some of them differently — `SERIALNUMBER` where OpenSSL says
`serialNumber`. `CardCertificate` therefore carries its own tables written to
OpenSSL's spelling, and **nothing in this repository can prove the two agree.**
The tests pin this platform's rendering so it cannot drift silently; agreement
with the twin needs real certificates on both platforms and belongs on the proof
ladder's card rung.

---

## 8. Platform-only surface

**Android only, and correct:** `NFCCardTransport` (over `IsoDep`),
`CCIDCardTransport`, their two seams `NFCLink` and `CCIDBulkLink` with the two
adapters that implement them, `CardProfileLoader.load(stream)`, and
**`TransportError.ProtocolViolation(reason)`** — the only ERROR CASE on this
list, for the reason in §3.1: CCID is a framing protocol this library speaks and
the twin has no site that could raise it.

**Not present, and must never be:** the reader-session seam and its nine types;
`ASN1Item` and `SimpleASN1DumpParser`; a second certificate parser; a
`writingCard` status; a union error type.

**Not present yet, expected:** nothing in the cryptographic half. The
BouncyCastle-backed certificate-reading helpers landed as private members of
`CardCertificate` rather than as a separate type, which is a narrower surface
than the twin's `OpenSSLCertificateReader` and needs no mirrored name.

**Present, internal, and NOT part of the shared surface:** the block ciphers
(`aesEncrypt`, `aesDecrypt`, `aesECBEncrypt`, `tripleDESEncrypt`,
`tripleDESDecrypt`, `desEncrypt`, `desDecrypt`), the two checksums (`mac`,
`desMAC`, `aesMAC`), the digests (`calcHash`, `calcSHA1Hash`) and the byte helpers
(`pad`, `unpad`, `xor`, `asn1Length`, `toAsn1Length`, `wrapDO`, `unwrapDO`). **The
NAMES are the twin's, letter for letter, so a reviewer reading both sides finds
the same function; only the VISIBILITY differs.** The twin makes them public
because its file layout put them in a shared module before the surface was written
down; `explicitApi()` here means anything public becomes part of a contract the
other platform would have to carry. A narrower surface is not a divergence worth an
entry in the contract.

---

## Where this platform's spelling differs, and why

Five things. Four are the contract's own recorded differences; the fifth is new
and is about files rather than about names.

1. **`transceive(CommandAPDU): ResponseAPDU`**, not the byte-array signature.
   Contract divergence 1.
2. **`CardProfileLoader.load(stream)`** instead of `load(contentsOf:)`. Contract
   divergence 2.
3. **`PACEInfo` keeps its `getX()` accessors.** Contract divergence 3.
4. **The typed-throws map is KDoc `@throws`.** Contract divergence 4.
5. **`NativeOperations.swift` is `StandardNativeOperations.kt`.** ktlint requires
   a file with a single top-level declaration to be named after it. File names
   are not in the contract; the TYPE name is unchanged.

And three things that are language, not divergence, and are not worth an entry in
the contract:

* `UInt8` is `Byte`, and `StatusWord.value` is an `Int` because Kotlin has no
  unsigned type in its Java-facing surface.
* Swift enums with payloads are Kotlin sealed classes with `UpperCamelCase`
  subtypes of the same names.
* `async throws` is `suspend`.

## Where this platform is WEAKER than the twin, said plainly

* **No compiler checks the thread-safety contract.** iOS has `Sendable` and a
  test that pins the conformance list. Here §1.1 is review plus four assertions
  in `ThreadSafetyContractTest`, and there is no JVM equivalent of Thread
  Sanitizer on this toolchain to fall back on.
* **Ten lines of platform surface remain unreachable from any JVM test**, and
  that is now the honest statement rather than "the two transports are". What
  cannot be checked without a device is: the four values `IsoDep` reports and the
  effect of writing its timeout; which exception class Android raises for a lost
  tag, a closed connection and an I/O failure; that `bulkTransfer` moves the
  bytes and that a real interface's endpoint pair is the one that is picked; and
  whether a real reader's timing and its chaining behave as the clause says. Each
  transport carries that list in its own KDoc. Everything else that used to be in
  this bullet is now executed.
* **`UsbDeviceConnection` has no thread-safety documentation either**, which is
  the same position `IsoDep` leaves `NFCCardTransport` in. That question WAS
  raised on `UsbCCIDBulkLink` rather than settled unilaterally, and it has now
  been **reviewed and approved as assertion 3 of 3** — see §1.1a for the ruling
  and the three claims it rests on. It is still recorded here as a place this
  platform is weaker, because approving an assertion does not make it checkable:
  the seam confines it to a class holding three `val`s, and nothing but review
  will ever confirm it. **This repository carries three unchecked assertions
  where the twin carries two**, and the difference is CCID, which the twin does
  not have.
* **`internal` IS NOT A GUARANTEE HERE AND IS ONE ON THE TWIN.** Kotlin compiles
  an `internal` constructor or member to a PUBLIC JVM one; Swift's `internal` is
  genuinely absent from the module's surface. Wherever this document says a type
  is `internal` on both platforms, the Kotlin half stops a Kotlin consumer and
  does not stop a Java one. It is closed properly for the one type where it could
  be walked past into a real invariant — `CardProfile`, §4.4 — and it is NOT
  closed for the rest, because none of them can be handed to `EIDReader`. Anyone
  adding a Kotlin `internal` and calling it parity with the twin should read §4.4
  first.
* **THE TEST COUNT IS NO LONGER WRITTEN HERE, AND THAT IS THE PROJECT'S OWN
  RULE APPLIED TO THIS DOCUMENT.** This bullet said "three hundred and forty-six
  tests, up from two hundred and sixty-eight", and it was stale within the week —
  the same defect-with-a-delay `war-council.yaml` names about counts in prose, in
  the document that is supposed to be the contract. The suite prints its own total
  on every run and `tools/verify-test-counts.sh` floors it; read those. What
  survives here is the part that is not a number: **a good deal of this suite is
  in `eidkit-android`, which had none, and exists because the two seams made the
  transports reachable. The total exceeds the twin's and that is NOT a claim to be
  ahead** — the excess is a CCID protocol suite the twin has no counterpart for,
  because it has no CCID. A count is a measurement, not a ranking.
* **The `bouncycastle`-provenance vectors are weaker evidence HERE than on the
  twin.** There BouncyCastle was a vector generator in a scratch harness and
  OpenSSL was the implementation, so those vectors were an independent oracle.
  Here BouncyCastle is the shipped provider, so they pin the wiring, the
  encodings and the argument order but are not independent evidence about a
  primitive. `secureMessagingAES` is the one group with no published anchor at
  all — the corpus says so in its own words — and
  `SpecVectorCorpusTest.onlyTheAESSecureMessagingGroupLacksAPublishedAnchor`
  names it so a second one cannot appear quietly.
* **No card proof.** A green CI run is not card proof and must never be described
  as such.
