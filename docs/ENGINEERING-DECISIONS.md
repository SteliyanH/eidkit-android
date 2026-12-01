# Engineering decisions

The places where this library does something a reader would not expect, with the
argument for each. Every one of them is also written at the code it governs; this
document exists so you can find them all in one sitting, and so that a decision
already argued once is not reopened from scratch.

If you are deciding whether to adopt EIDKit, read
[`POSITIONING.md`](POSITIONING.md) first — it says what this is and what it is
not. This document is the layer below.

Its counterpart in `eidkit-ios` covers the same decisions from the other side.
Where the two platforms differ, this document says so; where they agree, it says
that too, because agreement between two implementations of one protocol is the
property this project exists to hold.

---

## 1. Two Gradle modules, not one, and you probably want both

`eidkit-core` is a plain Kotlin/JVM library: the transport contract and decorator
chain, the card session, the card profile, the protocol engines, the operations
and the errors. **Nothing in it imports `android.*`.**

`eidkit-android` is an AGP library containing the two platform transports —
`IsoDep` and USB CCID — and nothing else. It declares no permission and no
hardware feature in its manifest; a library that declared them would silently
widen the manifest of every application depending on it.

**Why the split.** `IsoDep` needs a physical tag, `NfcAdapter.ReaderCallback`
needs an `Activity`, and the USB path needs a permission dialog. None of it is
reachable from a JVM test, and none of it can be deleted, because NFC and CCID are
the point of this platform. **A component the platform makes untestable does not
belong in a library whose whole claim is that it is verified** — so on iOS the
equivalent component was deleted, and here, where it cannot be, it is isolated
instead. The consequence that matters: `./gradlew test` runs the entire verified
surface of this library on a laptop, with no emulator and no card, and the part
that cannot be tested is a module a reviewer can read in one sitting.

**The rejected alternative** was a single AGP module with the platform types
behind an interface and `unitTests.isReturnDefaultValues = true`. That setting is
exactly the shape of a guard that reports success for a check that did not run.

**The cost is real**: two artifacts to publish, two version numbers to keep in
step, and a host that only wants the core still has to know which one to depend
on.

---

## 2. Every cipher is constructed by type, never selected by a string

`AESEngine`, `DESedeEngine`, `DESEngine`, `CBCBlockCipher`, `CMac` — each
constructed directly. There is no `Cipher.getInstance("DESede/CBC/NoPadding")`
anywhere in this library, and no transformation string of any kind.

**Two reasons, and the second is Android-specific.**

A string that selects an algorithm is a lookup table waiting to disagree with
another lookup table. The concrete failure it prevents was two cipher-NAME tables
that drifted apart, so a key length one accepted the other rejected, and a card
presenting a particular spelling of the Triple-DES identifier could not open a
session at all. There is one `DerivedKeySpecification` here and the spelling
question does not arise twice.

It also removes the question of **which installed JCE provider answered** — a real
question on Android, where the platform ships a stripped BouncyCastle of its own
under the same provider name. Constructing the engine reaches the BouncyCastle
this module depends on, and only that one, with no provider lookup to lose.

**The cost.** BouncyCastle's lightweight API has no padding, no key-length
checking and no mode-parameter validation of its own, so all three are written by
hand in `runBlockCipher`. That is more code than a `Cipher.getInstance` call — and
it is where several classes of key- and mode-handling mistake are answered in one
place instead of six.

**No BouncyCastle type appears in this library's public signatures.** That is why
`getParameterSpec()` returns a `String` — the standard curve name — where a naive
port would return an opaque provider object and force every caller into a cast.

---

## 3. The send sequence counter is sixteen octets under AES

ICAO Doc 9303 Part 11 §9.8.7 makes the counter eight octets under Triple-DES and
sixteen under AES. `SecureMessaging` stores it at `counterWidth(algorithm)` and
increments the stored octets with a carry across the whole width.

**Why the obvious Kotlin spelling is wrong.** Folding the counter into a `Long` is
what anyone writes first, and it is an eight-octet counter whatever the cipher.
Below 2^64 that is equivalent; at the boundary it is not. A narrow store wraps
back to zero instead of carrying into a half of the field it can never reach, and
a wrapped session is byte-for-byte indistinguishable from a fresh one — same
counter, same initialisation vector, same checksum input. That is precisely the
failure a counter exists to prevent.

The competing design was to keep the narrow store and widen only at the point of
use. It was rejected because the upper half would then exist in the increment and
nowhere else, which is the same split that produced the problem. One value, stored
at the width the clause gives it, is the whole fix — and it matters that the AES
initialisation vector is derived from the same stored value as the checksum.

The increment walks the stored octets. It does not go near a `Long`.

---

## 4. Triple-DES session keys carry a parity adjustment

ICAO Doc 9303 Part 11 §9.7.1.1 does not end the Triple-DES derivation at the
digest prefix. It assembles the key halves and then adjusts the parity bit of
every octet, and the published worked example prints the adjusted values.
`deriveKey` therefore ends on `oddParityAdjusted`.

**What moves is the key material and nothing else.** DES discards parity bits
during key scheduling, so the ciphertext is identical either way, and
BouncyCastle, OpenSSL and CommonCrypto all ignore them.

**What it buys is interoperability at the edges.** Anything that VALIDATES parity
refuses an unadjusted key at import rather than mis-enciphering with it — Java's
own `DESedeKeySpec.isParityAdjusted` does, and so do hardware security modules and
the middleware in front of them. That failure is a flat refusal on some platforms
and not others, which is the worst shape an interoperability bug can take: it
looks like a broken card.

`tripleDESKeyBundle` accepts exactly the two key lengths the document defines and
refuses everything else, rather than correcting a wrong length into something
plausible. A validation that RETURNS A VALUE for bad input is not a validation.

---

## 5. The PACE mapping returns domain parameters, never a key

TR-03110-3 §3.4.1 makes the output of Generic Mapping a set of DOMAIN PARAMETERS.
The mapping here returns `ECDomainParameters`; the ephemeral key pair over those
parameters is a separate value of a separate type.

**Why the distinction is enforced rather than merely observed.** The natural
implementation duplicates the mapping key and swaps its group, and that copies the
mapping PRIVATE SCALAR into the value the function returns — where it outlives the
scope that was supposed to free it, on every elliptic-curve PACE run. It is not
reachable from outside the library, and it is still a private scalar living
somewhere nobody put it deliberately.

The remedy is a type, not a check: a value that has no field a scalar could live
in cannot carry one. And the test asserts it BY TYPE — it enumerates the mapped
parameters' declared fields and requires each to be a public curve parameter, so a
future field that could hold a scalar fails the build rather than the review.

This is one place where Kotlin is at an advantage over the twin. On iOS the same
guarantee needs a hand-built keyless carrier and a retained deprecated OpenSSL
call, because OpenSSL 3 offers no way to express a curve whose generator you chose
without one.

---

## 6. Two comparisons are constant-time, and one library primitive backs both

The secure-messaging checksum and the PACE chip authentication token are both
short MACs over card-supplied data, compared against a value chosen by whoever
controls the link. `ByteArray.contentEquals` returns at the first differing byte,
which turns either comparison into a timing oracle: an attacker who can measure
rejection latency recovers the expected value one byte at a time, which is a few
thousand trials instead of an exhaustive search.

Both go through `constantTimeEquals` in `core/ConstantTime.kt`, over
`MessageDigest.isEqual`, which is the JDK's constant-time primitive. The iOS twin
has the identically named function over `timingsafe_bcmp(3)`. **The shared name is
the contract** — it is how a reviewer confirms both platforms compare the same way
in one grep.

Both also slice the COMPUTED checksum before comparing, never the card's, and
require the card's to be exactly the length the standard gives it. Slicing the
card's value and comparing it to itself is a check that can never fail, and it is
the defect that started this project.

---

## 7. Some mistakes are refused where the twin merely tolerates them

Three places where this library is stricter, deliberately, and where the reason is
that Kotlin makes the mistake easier to reintroduce than Swift does.

**An initialisation vector supplied in ECB is REFUSED**, and an IV parameter has
**no default value**. `iv: ByteArray = ByteArray(8)` compiles, reads innocently
and silently supplies a zero vector to every caller who forgets one. Swift's
optional made that omission visible at the call site; a Kotlin default hides it.
So the parameter is nullable, has no default, and both mistakes — an IV that
should have been used and was not, an IV supplied to a mode that has none — are
refused rather than silenced. Both current callers pass null, so nothing reachable
differs; what differs is what happens to the next caller who is wrong.

**The retail MAC refuses an input that is not whole blocks**, and refuses a short
key, rather than correcting either. A MAC computed over a PREFIX of the message
and reported as a MAC over the message is not a weaker check, it is a false one.

**Finite-field PACE is refused before step 2**, where the twin implements the
finite-field mapping and refuses two steps later. The named step in the error and
the reason a caller sees are identical on both platforms. Implementing a mapping
whose only consumer immediately refuses its output would be exactly the untested
branch, on the most security-sensitive page of the ceremony, that the declared
scope boundary exists to avoid.

---

## 8. The expected-length field is encoded at full width

Three encoding rules in secure messaging are worth knowing because a host can
reach all three through the public API:

| Rule | Clause | What the naive version does |
|---|---|---|
| the expected length is encoded at its full width | ISO 7816-4 §5.1, ICAO 9303-11 §9.8.4 | keeps only the low octet, so a request for a large response asks the card for a small one — and the checksum then covers a description of a command that was not sent |
| the short/extended length form is chosen from the data field as well as the expected length | ISO 7816-4 §5.1 | writes a two-octet length into a one-octet field once the body is large, producing bytes that do not parse as an APDU at all |
| an expected length of zero means the maximum | ISO 7816-4 §5.1 | reads it as "no expected length" and drops the data object that §9.8.4 makes mandatory whenever one is present |

The test for the second asserts that the output RE-PARSES, not merely that its
length field reads correctly. A length assertion alone would not catch bytes that
are not an APDU.

---

## 9. `SecureMessaging` does not claim to be shareable, and that is a refusal

`SecureMessaging` is not safe to publish to another thread, deliberately, on both
platforms. Guarding its fields individually would buy memory safety and advertise
a thread safety it would still not have: two overlapping protect operations would
emit commands carrying consecutive counter values in an order nobody chose —
memory-safe and protocol-dead. **A type that is safe to SHARE but not safe to USE
concurrently should not claim the guarantee.**

The assertion lands one level up instead, on `SecureMessagingWrapper`, which is
the thing that actually crosses a thread boundary. That wrapper CONSTRUCTS AND
OWNS its `SecureMessaging` and never hands the instance out, so nothing outside it
can obtain the object it is using. It also refuses a second concurrent exchange
itself, with `TransportError.SessionAlreadyInProgress`, rather than resting on a
collaborator a caller is free not to use.

The same refusal applies to `CardSession`, `StepInterpreter` and `PACEHandler`:
each is built inside one operation, used by one coroutine, and discarded when that
operation returns. Claiming shareability would invite a host to store a session
and reuse it across operations, and their state describes one authenticated
session with one card.

**Here this rests on review and on `ThreadSafetyContractTest`, not on a compiler.**
Kotlin has no `Sendable`. The mechanical rule that gets most types for free: a
class whose every property is a `val` of an immutable or already-safe type is safe
to publish, because the JMM guarantees visibility of final fields after
construction. A class with a `var`, or a `val` pointing at a mutable collection,
is not, and must guard it. [`API-NAMES.md`](API-NAMES.md) §1.1 is the full
contract, type by type.

One thing this platform can prove that the twin cannot: `NFCCardTransport`'s own
refusal of a concurrent exchange is exercised here against a `FakeNFCLink`. On iOS
there is no constructible conformer for CoreNFC's tag protocol, so the identical
claim goes untested there.

---

## 10. The library will not tell you whether an operation writes to the card

There is no read/write flag on an operation, and `CardSessionStatus` has no
read/write pair — it reports `Running(operation)`, carrying the operation's own
name.

**Because the library cannot know.** Operations are named by the PROFILE, which
the host supplies and may define freely. A read/write split would have to be
declared in configuration and then TRUSTED by the library, for the sake of a
progress message. The operation's name is already at the call site, it is what the
host asked for, and it stays true for operations this library has never heard of.

**What it does instead is name an owner.** `CardMutation` has four cases — `none`,
`writes`, `profileDecided`, `hostDefined` — and each names WHO knows, rather than
how confident the library is. This replaced a boolean, and the reason is the whole
point: **a boolean has no spelling for "I cannot know"**, so `false` was returned
where the library meant "not decidable", and a pre-write barrier read that as
"this step leaves the card as it found it". That was untrue of two step kinds whose
behaviour is chosen by parameters the profile supplies.

From those cases the library derives what it may legitimately act on: which steps
it refuses at load, and whether a `beforeWriting` barrier is offered and where it
fires. A write is defined as a command that EXISTS IN ORDER TO alter data the card
keeps after the session ends, determinable from the step kind alone. It
deliberately excludes retry counters — otherwise every operation would be a
writing operation, since PACE runs in all of them, and the barrier would mean
nothing — and volatile session state.

[`API-NAMES.md`](API-NAMES.md) §4.3 and §6.3 carry the full definition and the
seam.

---

## 11. The profile is data with a fixed vocabulary, and there is no expression language

The step interpreter understands a closed set of step kinds plus per-step
`expectSw`, `onSw` and `requires`. There are no loops and no expression evaluator.
A step that needs real computation names a `native` operation registered in code.

**The line, stated so a proposal can be judged against it:** if a proposed profile
field would require the interpreter to grow a loop or an expression evaluator, it
belongs in code. This is the lesson of every project that set out to build a
general smart-card DSL — they all ended up embedding a scripting language, and
then owning its security surface.

Cryptography is on the code side of that line without exception. The card says
which algorithm applies, through object identifiers it supplies at runtime, and
**the profile may not override it**.

### The consequence a profile author feels: some things are refused at LOAD

A profile is data, and data supplied by the host decides what commands the card
sees. So the claims this library makes ABOUT that data have to be enforced at load
rather than hoped for.

The clearest case is the signing claim. README says the card signs this library's
own digest of the challenge's UTF-8 octets and nothing else. That is a statement
about a step list the PROFILE writes, made by the library that runs it — and three
profiles could satisfy every structural rule and break it completely:

* one that hashes AFTER the signing command, so the card signs bytes an earlier
  step read off a card file;
* one with no signing command at all, returning an authentication step's output
  over the holder's PIN as the signature;
* one that returns bytes read off a card file directly.

`CardProfileLoader` therefore binds the OUTPUT: the step that writes the key the
method returns must be the signing command, must send this library's own digest of
the challenge, and must run after that digest is computed.

### And then a load-time rule was the wrong shape, five times running

**THAT REFUSAL WAS REWRITTEN FIVE TIMES, AND EVERY VERSION WAS CORRECT AND
INCOMPLETE.** It saw only `establishSession`; then only `changeReferenceData`
counted as a write; then four conditions bound the INSTRUMENTS and left the
output free; then ordering was free; then it compared the DECLARED `into`. Each
fix answered exactly what the previous review found, and each was evaded by
something one layer deeper.

The pattern is worth naming, because it is not a story about carelessness. **A
rule read out of a profile is a PREDICTION about what the interpreter will do,
and the interpreter has semantics a profile cannot show:**

* the key a step writes is `step.into ?? ContextKey.hashedChallenge`, so a second
  `hashChallenge` with no `into` writes the digest key while a scan comparing
  declared keys compares `nil`. With `credential: "pin"` the card signs the
  HOLDER'S PIN and the host is handed it as a signature — an offline
  PIN-guessing oracle;
* a dotted reference resolves against PROFILE METADATA before the operation
  context, so a digest key spelled `keys.signing.ref` makes every name in the
  profile agree while the signing command is sent a key reference byte;
* `pso` P1/P2 are the profile's, so two PERFORM SECURITY OPERATIONs over the same
  digest satisfy every rule and the wrong one's answer comes back.

### So the sixth answer is not a sixth rule

**The property is checked where it is a fact: at the moment the value is handed
back.** Every value in an operation context is stamped, by the code that produced
it, with where it came from — the branch that read the file, sent the command, or
resolved the reference. `signChallenge` returns only the card's answer to a
signing command carrying this library's own digest, taken with the algorithm the
caller chose, of the challenge the caller supplied, and only when exactly one such
answer was kept during the operation. `readCertificateChain` returns only octets
read out of a card file.

This is not a new mechanism. Transcript redaction already works this way: the
layer that KNOWS a value is a credential says so, and the recorder blanks anything
carrying it. This is the same idea travelling the other way.

**The stamp is not in the value, and that is the whole of why a profile cannot
forge one.** A profile can decide what a context entry CONTAINS; the stamp lives
beside the value, in a map only the library writes, in a closed vocabulary no
profile field can name. Host code reaches one write — the public subscript — and
it records the host operation by name, which `signChallenge` refuses.

**THE LOAD-TIME REFUSALS STAY.** They fail earlier, they fail more cheaply, they
fail without a card, and they stop the ceremony being RUN at all. The return-time
check cannot un-ask a card that has already answered; what it stops is the result
being BELIEVED. Neither is the other's replacement.

**What is still not bound is which operation the profile asks the card to
perform.** The parameter bytes come from the profile, and this library will not
read meaning into a card's parameter bytes — that is the same boundary it holds
everywhere else. What the return-time check adds is a refusal to GUESS: two kept
card answers to one digest make it undecidable which is the signature, so it
throws rather than picking. A single signing command with whatever parameters the
profile likes is still accepted, and that is the honest floor — the chain of
custody of the octets, not a pretence of card semantics. Nor is it a claim that a
signature VERIFIES: this library holds no public key and performs no
verification.

[`CARD-PROFILE.md`](CARD-PROFILE.md) documents the vocabulary and the shape each
standard operation must have; `eidkit-core/.../profile/ProfileRefusals.kt` states
each refusal and what it is for, and
`eidkit-core/.../profile/ValueProvenance.kt` states the return-time check and the
argument that its stamp cannot be forged from a profile.

---

## 12. What the specification corpus pins, and what it cannot prove

The cryptographic core is judged against a corpus of known-answer vectors in
`Fixtures/spec-known-answer-vectors.json`. It is worth understanding what kind of
evidence that is, because "we have test vectors" is a claim people make about
mirrors.

**No vector was produced by the code under test.** Every value came from at least
two of three independent sources, and is trusted only where two agree:

1. **The published document** — ICAO Doc 9303 Part 11, BSI TR-03110 Part 3,
   RFC 4493, RFC 5639, FIPS 186-4, NIST SP 800-38A and SP 800-38B.
2. **A reference written from the specification text**, in Python over the
   `openssl` command line, sharing no code with either library.
3. **BouncyCastle**, driven from a JVM harness separate from this build.

A value that (2) and (3) agree on, and that lands on a figure printed in a
document, cannot be a shared misreading of the specification, because two of the
three never read it. **The rejected alternative was to capture vectors from the
implementation and label them "baseline"**, which would have been an afternoon's
work and worth nothing: a mirror is not an oracle. This applies with particular
force here — the predecessor this library replaces is a translation of an upstream
whose defects are itemised, so agreeing with it byte for byte would have certified
them. A symmetric-agreement test is blind to a shared defect.

**What is covered, and from where:**

| Area | Anchored by |
|---|---|
| AES-CMAC | RFC 4493 §4 and SP 800-38B D.1–D.3, plus every message length across a block boundary |
| AES-CBC and AES-ECB | SP 800-38A F.1 and F.2, all three key lengths |
| Key derivation | the published BAC worked example (Triple-DES), the published PACE worked example (AES-128), and the longer AES key lengths |
| PACE Generic Mapping | the full published chain on BrainpoolP256r1, and the same procedure on NIST P-256 |
| Secure messaging | the complete published Triple-DES transcript — commands, responses and the counter at every step |
| Send sequence counter | the increment rule, proved by that transcript; the width, tested directly |
| The PACE ceremony end to end | the published worked example replayed through the real `doPACE` |

**What it does NOT prove, stated rather than left to be discovered:**

* **The BouncyCastle-provenance vectors are weaker evidence HERE than on the
  twin, and this is the honest asymmetry.** On iOS, BouncyCastle was a vector
  generator in a scratch harness and OpenSSL was the implementation, so those
  vectors were an independent oracle. Here BouncyCastle is the shipped provider.
  They pin the wiring, the encodings and the argument order — which is real and is
  most of what a port gets wrong — but they are **not independent evidence about a
  primitive**.
* **No published AES secure-messaging transcript was found.** That group is
  computed over the PACE example's published session keys and has no published
  anchor at all. The corpus says so in its own `example` field, and a test names
  that group so a second unanchored group cannot appear quietly.
* **No published PACE worked example on a NIST curve exists.** Those vectors are
  computed. They prove curve-independence, not conformance.
* **Three subsection numbers are uncertain, and the corpus says so per vector** in
  a `citationStatus` field rather than asserting a clause it cannot stand behind.
  The values are certain and the appendices are identified by title; it is the
  sub-numbering that is flagged. A citation nobody can check is worse than a gap.
* **None of it is card proof.** A green CI run is not card proof and must never be
  described as one.

**The corpus is one file on both platforms.** It is byte-identical to the iOS
twin's copy and `SpecVectorCorpusTest` pins its SHA-256, exactly as
`SharedArtefactParityTest` pins the schema, the template profile and
[`CARD-PROFILE.md`](CARD-PROFILE.md). Two implementations that agree with each
other can be wrong together; only a spec-derived oracle that is the SAME FILE on
both sides says otherwise. A corpus that drifts is worse than no corpus, because it
still looks like a check. Changing a vector means changing it in both repositories
in one review, at which point both pins fail until both are updated. **That is the
mechanism, not a side effect.**

### The internal seam that makes the end-to-end replay possible

`doPACE` draws two random private keys, so a published ceremony cannot be driven
through it unmodified — which for a long time left the ARITHMETIC pinned and the
ORDER the data objects are exchanged in pinned by nothing. `PACEPrivateKeySource`
supplies those two values and only those two — the two TR-03110-3 §3.2.2 and
§3.2.3 require to be random.

It is safe for three reasons, each independently answering a different objection:

1. **It is internal.** `PACEHandler.privateKeySource` is not public and no
   consumer of this library can reach it.
2. **The default is the CSPRNG and is what production runs.** One test asserts the
   default and another asserts the consequence — that two runs with it send
   different mapping keys.
3. **Using it is loud.** Every supplied scalar is logged at error level, by role,
   with no key material in the message.

**The password key is deliberately not in the seam.** It is derived by a published
function and is already pinned by the corpus, so a seam there would reveal nothing
and endanger everything.

The replay asserts the round-trip count and their order, which data object each
value carries, and — through behaviour rather than a getter — that the session
reaching secure messaging carries the published keys counting from zero. Mutations
are proved to be caught: a counter starting at one, a wrong chip token, and any of
the chip's data objects arriving under a neighbouring tag.

One value in it is deliberately not the document's, and the test says so: the
published password key comes from an MRZ by way of a digest seed, while `doPACE`
derives from the password's own octets. The published key and its ciphertext are
pinned separately.

---

## 13. A hazard specific to this platform's ASN.1

**BouncyCastle's `Certificate` is LAZY.** `getInstance` accepts a SEQUENCE of the
right shape and the accessors decode their members on first read, so a
well-formed-looking but corrupt certificate can throw an untyped exception out of
a getter long after `decode` returned successfully — past every guard that was
supposed to convert it into this library's error taxonomy.

Field extraction therefore happens INSIDE the guard, not after it. This is the
Kotlin/BouncyCastle analogue of the same hazard `ASN1InputStream` presents, and it
was found by a corruption matrix rather than by reading, which is the argument for
having the matrix.

---

## 14. Not implemented, and why each is a boundary rather than a gap

[`POSITIONING.md`](POSITIONING.md) lists these for someone deciding whether to
adopt the library. The short form:

* **One real card, and the fix it forced is not yet re-proven.** Every test is
  synthetic. The one real card this library has met found a defect the whole
  suite missed, in how `unprotect` handled warning status words
  (`SecureMessagingWarningStatusTest`); the fix has not yet been run against a
  card, and no amount of green CI moves that.
* **What needs a device has no device test.** Both transports sit behind seams
  thin enough that every decision above them runs on a plain JVM against a fake.
  What still needs a device is listed in each transport's KDoc and is about ten
  lines long — none of it a decision.
* **No thread sanitizer.** §9 above.
* **Finite-field PACE, Chip Authentication, Terminal Authentication, Passive
  Authentication, PACE-CAM and Integrated Mapping.** Each is a declared boundary
  with a refusal a caller can see, not an unfinished branch. See
  [`POSITIONING.md`](POSITIONING.md).
* **There is no card-recognition tree.** The loader validates exactly the profile
  it is handed.
