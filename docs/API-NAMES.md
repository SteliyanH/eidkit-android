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
including §1.1 (thread safety, and the overlap refusal), §2.1 (the host owns the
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
| **stub** | The type exists with the contract NAME, the real SIGNATURE and the doc comment that carries its reasoning. Its body raises `NotImplementedError`. `NotYetPortedTest` asserts that it does, so a wave cannot leave one behind by accident. |
| **not yet ported** | Does not exist in this repository at all. |
| **deleted** | Removed from the contract on BOTH platforms. Must not be implemented here. |

A stub is not a placeholder for a decision — the decisions are made and written
into the doc comments. It is a placeholder for **bytes**, and no bytes are ported
by transcription.

**This paragraph used to end "each wave lands behind a byte-parity harness
against the predecessor plus known-answer vectors from the published
specification", and NO SUCH HARNESS HAS EVER EXISTED IN THIS TEST TREE.** The
sentence was inherited from the iOS twin, where the predecessor was the artefact
being extracted and parity was the right first question. What every wave here
actually lands behind is a SPEC-DERIVED ORACLE: the 94-vector published
known-answer corpus, held byte-identical to the twin's copy and pinned by
SHA-256 in `SpecVectorCorpusTest`, plus the three SHA-256-pinned shared
artefacts and a transport-level ceremony test. That is a STRONGER bar and not a
relaxation, and the reason is the same objection this repository already applies
one level down: **a symmetric-agreement test is blind to a shared defect.** The
predecessor is a translation of an upstream whose defects are itemised in
`war-council.yaml`, so agreeing with it byte for byte would have certified them.
The PROOF LADDER there now says this in the same words.

**There are no stubs left.** The column is kept because a later wave may add one,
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
| `SecureMessagingWrapper` | **present** | Lock, `install`, `remove`, `isEstablished` and `transceive`. The session is claimed in one guarded step and used outside the lock, because holding a `ReentrantLock` across a suspension point deadlocks a dispatcher. Carries assertion 2 of 3. Its place in the ASSEMBLED chain — 61xx below it, recording above it — is pinned by `TransportWrapperTest`. |
| `RecordingWrapper` | **present** | Guarded mutation, snapshot `transcript`, and a failed exchange is not recorded. The GUARD, as distinct from the snapshot, is pinned under genuine parallel callers. |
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
| `EIDReader` publishable with nothing asserted | **present** |
| `CardSession`, `StepInterpreter`, `PACEHandler`, `SecureMessaging` NOT publishable | **present** (stated in KDoc on each) |
| assertion count is exactly three | **present** — `NFCCardTransport` (1 of 3), `SecureMessagingWrapper` (2 of 3) and `UsbCCIDBulkLink` (3 of 3). `CCIDCardTransport` adds none: it holds no platform handle at all, only a `CCIDBulkLink` and an `AtomicInteger`, and both transports assert by reflection that they have no mutable field. **The third was RAISED on `UsbCCIDBulkLink` as a review question rather than added unilaterally, and has since been reviewed and APPROVED** — see §1.1a below for the ruling and where the argument lives. Pinned by `ThreadSafetyAssertionCountTest`, which names all three and fails if a fourth type acquires one |

### §1.1a — the third assertion: the ruling, and where the argument lives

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
| `ProfileFile`, `ProfileCredential`, `ProfileKey`, `ProfileKeySlot`, `ProfileOperation`, `ProfileStep` | **present** |
| `ProfileValue`, `RuntimeValue`, `OperationContext`, `NativeOperation` | **present** |
| `PreWriteCheck` | **present** — a `fun interface` here, a `typealias` on the twin, which is the same shape each language spells its own way. See §6.3 |
| `ProfileStepKind.writesToCard` | **present** — true for exactly one kind on both platforms, pinned by `MirroredNamesTest.theWritingStepKindIsTheSameOneOnBothPlatforms` |
| `ProfileStepKind`, `FileSelectionMode`, `CredentialKind`, `CardKeyType` | **present** — wire values pinned by `MirroredNamesTest` |
| `StatusWordPattern` | **present** |
| `StatusWordMapping` | **present** |
| `StatusWordTable` | **present** — `includeISODefaults = false` builds a table that knows ONLY what it was given |
| `StepInterpreter` | **present** — `run` dispatches every step kind; the card-touching ones reach `CardSession` stubs |
| `JSONCursor`, `JSONValue` | **present** — **internal on both platforms**, never API. This platform also owns the PARSER: `eidkit-core` may not import `android.*`, so `org.json` is unavailable and the JDK ships none, so nobody else's hardening applies to it. `JSONParserFuzzTest` covers lone surrogates, OBJECT nesting (a different recursion from the array one) and the `Int` boundary. |

`CardKeyType` carries no byte value, and `MirroredNamesTest.cardKeyTypeCarriesNoByteValue`
asserts it by enumerating the type's fields — because the predecessors put the
reference byte in the raw value and then hard-coded one of the two.

### §4.2 — A PROFILE WHOSE `establishSession` WRITES IS REFUSED AT LOAD

**Present on both platforms, and no new error case was invented for it.**
`CardProfileLoader` walks `establishSession`'s step list and throws
`ProfileError.InvalidValue`, naming `operations.establishSession.steps[n].op`
and saying that the step writes to the card while session establishment runs
before any pre-write check can see what the card returned.

**The attack it refuses.** `EIDReader` runs `establishSession` before every
operation and runs it WITHOUT the caller's `beforeWriting` check, because at
that point the card has returned nothing for a check to inspect. A hostile
profile exploited exactly that gap: put a `changeReferenceData` step into
`establishSession`, and a SECOND one into the operation the host actually asked
for, so the `NoWriteStepToGuard` validation still accepts the host's callback
and the host believes it is guarded while an unguarded write has already
happened.

**Why at load rather than at run time.** Running `establishSession` under the
same barrier was the alternative and it is worse: the barrier's whole content is
a snapshot of what the card has returned so far, and before session
establishment that snapshot is empty — the check would be handed nothing to
decide on and would have to say yes. The limit is stated rather than hidden: a
`native` step is not a write, so a host that registers a writing native
operation into `establishSession` owns that, because the library cannot see
inside code the host supplied.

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
the 94-vector corpus held byte-identical to the eidkit-ios copy and pinned by
SHA-256 in `SpecVectorCorpusTest`.

**Three return types differ from the scaffold, and each is recorded here rather
than in the contract, because the contract names methods and not types:**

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
    signChallenge(challenge, pin, can, keyType, digest): SignedChallenge
    changePin(oldPin, newPin, can, beforeWriting)
    unblockCard(puk, newPin, can, beforeWriting)
    readCertificateChain(pin, can): CertificateChain
    run(operationNamed, context, beforeWriting)
```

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

**`signChallenge` and `readCertificateChain` do NOT carry it, and not by
oversight.** Neither mutates the card, and both RETURN the certificate they read.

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
* **Three hundred and forty-six tests**, up from two hundred and sixty-eight.
  Seventy-eight of the new ones are in `eidkit-android`, which had none, and they
  exist because the seams made the two transports reachable. The count exceeds
  the twin's and that is NOT a claim to be ahead: what the extra tests buy is a
  ceremony suite and a CCID protocol suite the twin has no counterpart for,
  because it has no CCID. The number is the honest measure and it is not a
  ranking.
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
