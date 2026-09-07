# EIDKit for Android — mirror status

**The contract lives in `eidkit-ios/docs/API-NAMES.md`.** This document does not
restate it and must not be read as a second copy of it: two copies of a contract
is the failure mode the contract exists to prevent. What lives here is the
**ledger** — one row per contract type, saying whether this platform has it, and
in what state.

**Last verified against the source tree:** 2026-09-07 (transport and profile
layers landed; the crypto half is still stubbed).
**Contract revision covered:** the 2026-09-07 revision of the iOS document,
including §1.1 (thread safety), §2.1 (the host owns the reader session) and §2.2
(`CardSessionStatus` is two cases).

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
by transcription: each wave lands behind a byte-parity harness against the
predecessor plus known-answer vectors from the published specification.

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
| `SecureMessagingWrapper` | **present** (guard), stub (`transceive`) | Lock, `install`, `remove`, `isEstablished` are real. |
| `RecordingWrapper` | **present** | Guarded mutation, snapshot `transcript`, and a failed exchange is not recorded. |
| `LoggingWrapper` | **present** | Header, two lengths and status word. Never a body. |
| `ReplayTransport` | **present** | Cursor claimed and advanced as one step, before the divergence check. |
| `TranscriptEntry` | **present** | Arrays copied in and out. |
| `CommandAPDU` | **present** | Codec for all seven ISO cases; an empty body normalises to absent, as CoreNFC does. |
| `ResponseAPDU` | **present** | Same. |
| `StatusWord` | **present** | |
| `NFCCardTransport` | **present** (capabilities), stub (`transceive`) | `eidkit-android`. Carries assertion 1 of 2. |
| `CCIDCardTransport` | stub | `eidkit-android`. Android-only; not on the iOS surface. |

### §1.1 — the thread-safety contract

| Obligation | Status |
|---|---|
| `CardTransport` / `CardTransportWrapper` state the obligation in KDoc, in the contract's own words | **present** |
| four pure decorators own nothing but `base` | **present** |
| `RecordingWrapper` guards its mutation and returns a snapshot | **present**, pinned by `ThreadSafetyContractTest` |
| `ReplayTransport` claims and advances its cursor as one step | **present** |
| `SecureMessagingWrapper` reads and writes its one mutable field only under its lock, at all four sites | **present** |
| `SecureMessaging` does NOT claim shareability | **present** (a refusal, so it is present by being absent) |
| `DirectCardConnection` refuses overlap; `statuses` is a snapshot | **present**, pinned by `ThreadSafetyContractTest` |
| `EIDReader` publishable with nothing asserted | **present** |
| `CardSession`, `StepInterpreter`, `PACEHandler`, `SecureMessaging` NOT publishable | **present** (stated in KDoc on each) |
| assertion count is exactly two | **present** — `NFCCardTransport`, `SecureMessagingWrapper` |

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
| `CardSession` | **present** (shape and credential state), stub (every command) | `session/CardSession.kt` |
| `ChunkedReadPolicy` | **present** | Including `degrade()`, which Android previously lacked (§2.4 row 2) |
| the eleven `CardSession` commands | stub | Real signatures, empty bodies |
| the six-type reader-session seam | **deleted** | Not implemented, and must not be |
| the five removed `CardSessionStatus` cases | **deleted** | Not implemented, and must not be |

---

## 3. Errors

| Contract name | Status | Note |
|---|---|---|
| `CardError` — all 27 cases | **present** | `openSSL` is `BouncyCastle` here, the one legitimate difference |
| `TransportError` — all 12 cases | **present** | |
| `ProfileError` — all 12 cases | **present** | |
| `PACEStep` — all 6 cases | **present** | |
| the typed-throws map | **present, as KDoc `@throws`** | The fifth platform difference, and the only one that cannot be made to disappear |
| `EIDReader` throws three types, documented as such | **present** | Stated on `EIDReader`, in the contract's own words |

Swift models these as enums; Kotlin models each as a sealed class whose subtypes
carry the same names in `UpperCamelCase`, and each extends `Exception` because
that is how a Kotlin caller receives a failure.

---

## 4. Profile

| Contract name | Status |
|---|---|
| `CardProfile` and all ten members | **present** |
| `CardProfileLoader.load(data)` | **present** |
| `CardProfileLoader.load(stream)` | **present** — divergence 2, the assets-are-streams one |
| `CardProfileLoader.template()` | **present** — resource path pinned by `SharedArtefactParityTest` |
| `ProfileFile`, `ProfileCredential`, `ProfileKey`, `ProfileKeySlot`, `ProfileOperation`, `ProfileStep` | **present** |
| `ProfileValue`, `RuntimeValue`, `OperationContext`, `NativeOperation` | **present** |
| `ProfileStepKind`, `FileSelectionMode`, `CredentialKind`, `CardKeyType` | **present** — wire values pinned by `MirroredNamesTest` |
| `StatusWordPattern` | **present** |
| `StatusWordMapping` | **present** |
| `StatusWordTable` | **present** — `includeISODefaults = false` builds a table that knows ONLY what it was given |
| `StepInterpreter` | **present** — `run` dispatches every step kind; the card-touching ones reach `CardSession` stubs |
| `JSONCursor`, `JSONValue` | **present** — **internal on both platforms**, never API. This platform also owns the PARSER: `eidkit-core` may not import `android.*`, so `org.json` is unavailable and the JDK ships none. |

`CardKeyType` carries no byte value, and `MirroredNamesTest.cardKeyTypeCarriesNoByteValue`
asserts it by enumerating the type's fields — because the predecessors put the
reference byte in the raw value and then hard-coded one of the two.

---

## 5. Protocol engines

Everything in this section is a stub, and everything in it is a later mission
with its own byte-parity harness.

| Contract name | Status |
|---|---|
| `PACEHandler` (`doPACE`, `hashChallenge`) | stub |
| `PACEChannel` (all three members) | **present** — it is an interface with no body to port |
| `PACEInfo` and its ten `getX()` accessors | stub — divergence 3, the accessors are kept |
| `PACEMappingType`, `HashAlgorithm`, `SecureMessagingAlgorithm` | **present** |
| `SecurityInfo` | stub |
| `CardAccess` | stub — decodes DER with BouncyCastle; must NOT grow an `ASN1Item` equivalent |
| `SecureMessaging` (`protect`, `unprotect`) | stub |
| `SecureMessagingSessionKeyGenerator` and its `Mode` | **present** (`Mode`), stub (`deriveKey`, `getHash`) |
| `constantTimeEquals` | **present** — `MessageDigest.isEqual` |
| finite-field PACE | **deliberately out of scope**, declared in KDoc on `PACEHandler` |

`constantTimeEquals` exists before anything that uses it, on purpose: the open
item in the contract's §5 is that this platform's `checkMac` compares with
`ByteArray.contentEquals`. The replacement is here waiting.

---

## 6. Operations

| Contract name | Status |
|---|---|
| `EIDReader` and its five methods | **present** (shape), stub (bodies) |
| `SignedChallenge`, `CertificateChain` | **present**, including the Base64 conveniences |
| `StandardOperation`, `NativeOperationName`, `ContextKey` | **present** — wire strings pinned by `MirroredNamesTest` |
| `StandardNativeOperations` | stub |

`newPin` on `unblockCard` and `keyType` on `signChallenge` have no defaults. Both
were hard-coded in a predecessor and both are named in the KDoc as such.

---

## 7. Certificates

| Contract name | Status |
|---|---|
| `CardCertificate` and all twelve members | stub — every format decision is written into its KDoc |
| `CertificateField` | **present** |
| `OpenSSLUtils`, `OpenSSLError`, `OSSLParameter` | **iOS only** — no counterpart here, and none is wanted |
| `X509Wrapper` | **deleted** — must not be regrown |

The three format decisions (`serialNumber` signed magnitude in uppercase hex,
`notBefore`/`notAfter` as instants, RFC 4514 names with non-ASCII NOT escaped),
the trailing-bytes check and the negative matrix are all stated on the type. The
BouncyCastle-specific hazard — `ASN1InputStream` leaving trailing data unread —
is named where OpenSSL's `d2i_X509` is named on the other side.

---

## 8. Platform-only surface

**Android only, and correct:** `NFCCardTransport` (over `IsoDep`),
`CCIDCardTransport`, `CardProfileLoader.load(stream)`.

**Not present, and must never be:** the reader-session seam and its nine types;
`ASN1Item` and `SimpleASN1DumpParser`; a second certificate parser; a
`writingCard` status; a union error type.

**Not present yet, expected:** a BouncyCastle-backed equivalent of the
certificate-reading helpers, which is not part of the shared surface and needs no
mirrored name.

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
* **`NFCCardTransport` and `CCIDCardTransport` are unreachable from any JVM
  test**, exactly as `NFCCardTransport` is on iOS. That is why they are alone in
  a separate module and why they are as thin as they are.
* **One hundred and forty-five tests**, up from nineteen. The iOS twin has 238.
  The gap is now the crypto half — PACE, secure messaging, the certificate
  reader and the card session's own commands — which waits on the known-answer
  vector corpus. The number is still the honest measure.
