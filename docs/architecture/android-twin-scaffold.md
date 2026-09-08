# Raising eidkit-android — the scaffold

**Date:** 2026-09-07
**Squad:** Necromancer
**Scope:** structure only. No PACE, no secure messaging, no crypto, no CCID
protocol, no certificate handling. Those are later missions, each behind a
byte-parity harness.

Future councils: this file exists so you do not re-derive these. Five decisions
were genuinely contested; the rest followed from the contract.

---

## DECISION 1 — Two Gradle modules, not one

`eidkit-core` is a plain Kotlin/JVM library. `eidkit-android` is an AGP library
containing only `NFCCardTransport`, `CCIDCardTransport` and, later, asset
loading. Nothing in `eidkit-core` may import `android.*`.

**Why.** `docs/API-NAMES.md` §2.1 deleted the iOS reader-session seam with the
argument that *a component the platform makes untestable does not belong in a
library whose whole claim is that it is verified.* That argument does not stop at
the seam. `IsoDep` needs a physical tag; `NfcAdapter.ReaderCallback` needs an
`Activity`; the USB path needs a permission dialog. None of it is reachable from
a JVM test, and none of it can be deleted, because NFC and CCID are the point of
this platform.

So it is isolated instead. The consequence that matters: `./gradlew test` runs
the entire verified surface of this library on a laptop, with no emulator and no
card, and the part that cannot be tested is a module a reviewer can read in one
sitting.

**Cost.** Two artifacts to publish and two version numbers to keep in step, and a
host that only wants the core still has to know which one to depend on. A single
AGP module would have been one artifact and would have made every unit test an
Android unit test — which on this toolchain means Robolectric or an emulator for
code that has nothing to do with Android. Not worth it.

**Rejected alternative:** one AGP module with the platform types behind an
interface and `unitTests.isReturnDefaultValues = true`. That setting is exactly
the shape of a guard that reports success for a check that did not run.

---

## DECISION 2 — The constants gate forbids the SHAPE, not the VALUES

The iOS twin's `tools/card-constants.rules` is a **denylist**: it names the real
file identifiers, the real command headers and the real reinterpreted status
word. This repository's rules file names none of them. It carries three kinds:

* `run` — an unexplained multi-byte literal in library source, or three bytes in
  prose and commit messages;
* `context` — a line that binds a key reference or a file identifier and carries
  any byte at all;
* `wording` — a card-specific meaning written in prose, where no byte appears.

**Why.** The mission's binding constraint is that no card-specific constant may
appear in this repository, in code, tests, fixtures, docs or commit messages. A
denylist would put six of them in `tools/card-constants.rules`, permanently, in a
file destined for public GitHub. iOS accepted that trade; this repository could
not, and the shape rules turn out to be **strictly stronger for the property that
matters** — they catch the identifiers of a card nobody has written a rule for.

**Cost, and it is real.** A whitelist gate produces work. Every legitimate ISO
7816-4 byte in library source needs one line of justification: an inline
`spec-cite` marker, or an allowlist entry naming the exact path and the exact
value. Measured on the founding tree: **four markers and four allowlist entries
across fifty files.** And the gate's strength now depends on reviewers reading
citations rather than rubber-stamping them, where a denylist depends on nothing.

**Kept compatible on purpose.** The engine still accepts the iOS
`sequence`/`citable`/`byte` rule kinds unchanged, and `EIDKIT_EXTRA_RULES` will
append a rules file from anywhere. A private denylist can therefore be run
against this tree without living in it — and if the variable is set to something
unreadable, the gate refuses to run rather than scanning without it.

### Three findings from the first hour, which is why the corpus is not optional

1. **The bare-hex pass fired on the English language.** `header` contains `eade`.
   So do `decade`, `facade` and `deadbeef`. Under a denylist this is harmless — a
   word does not equal a specific forbidden value. Under a shape rule it is a
   false positive on ordinary prose, and the very first corpus run reported
   `tools/scanner-tests/pass/testRun__allowlisted.txt` as carrying the constant
   `EADE`, out of a fixture whose entire job was to stay silent. Fixed by
   requiring a run to be delimited on both sides AND to look like data — a digit,
   a separator, or a quote. `pass/testRun__hex-letter-words.txt` pins it.
2. **`git ls-files -z` was read into a bash variable.** A bash variable cannot
   hold a NUL byte, so the string was empty and the tree loop read nothing. The
   record floor caught it: the gate printed *"scanned only 0 tracked text files,
   floor is 20"* where a gate without a floor would have printed *"clean"*. This
   is the carried-forward lesson landing on the very first run.
3. **The loose decimal pass turned ordinary test code into byte data.**
   `assertEquals(1, list.size)` and `entry.command[0]` fed the rolling window,
   and six lines of that reassembled into five-byte "constants". Narrowed: the
   numeral must follow `=` or `[` and END its item, and a `[` that follows an
   identifier is an index rather than a literal.

### FINDING, AFTER THE FACT — the guard contained what it guards against

The whole of the above was written while three files in `tools/` each carried a
real certificate path, in the **worked example** that explained what the scanner
catches. It came across verbatim when the engine was ported from the iOS twin's
comments, and `tools/card-constants.rules` opened by claiming to name no card
constant while a line further down the same file did.

Nothing could have reported it. The scanner excludes its own files from every
scan by design — they carry the matching logic, so scanning them would fire on
every rule. That exclusion is correct and it is also a blind spot, and the blind
spot is exactly where the example lives.

**The rule this produced, now in `war-council.yaml`: a guard must not contain
what it guards against, including in its comments, its fixtures and its own
documentation.** Every worked example is now an invented value already used by
`tools/scanner-tests/`, so the prose and the fixtures agree and a reader can
check one against the other. The pedagogy is identical — "a path written one
byte per line, in decimal" is demonstrated exactly as well by digits that mean
nothing.

Two lessons for the purge itself, which future councils should not re-learn:

* **A literal `grep` is not verification.** It reported zero, correctly, and it
  would have reported zero for `0xAB, 0x01` as well — the split form it cannot
  see. The check that counts is running the engine over every object in the
  store with a private denylist, because the engine normalises before it
  matches.
* **The trap catches you while you are writing about the trap.** The sentence
  immediately above originally used the REAL first two bytes as its example of
  "the split form grep cannot see", in a paragraph explaining why worked
  examples must be invented. It was caught by the final sweep, one command after
  it was written. That is how strong the pull is toward a realistic example, and
  it is why the rule has to be mechanical rather than a matter of care.
* **A clean run only means something with a positive control.** The denylist run
  was re-run against injected split-hex and one-byte-per-line records and
  confirmed to fire, before its clean result over the real objects was believed.

### The two deliberate holes, stated rather than hidden

* **A run of one repeated byte is not a finding** — `0000`, `FFFF`, `FFFFFFFF`.
  In real source those are masks, padding and zero-filled test arguments, by the
  dozen. A card whose file identifier is a single repeated byte would slip past
  this rule. The `context` rules and any private denylist still see it.
* **`Schema/card-profile.schema.json` is out of scope.** It is a JSON Schema, so
  it is mostly regular expressions, and `^[0-9A-Fa-f]{2}$` reads as the byte run
  `9AFA` to any hex scanner. Scanning it produced eleven findings and not one
  constant. The control that replaces it is stronger, not weaker:
  `SharedArtefactParityTest` pins the file's SHA-256 against the eidkit-ios copy,
  so any edit at all fails the build and names the file. A digest cannot be
  argued with.

---

## DECISION 3 — Byte-identical shared artefacts, pinned by digest

`Schema/card-profile.schema.json` and the empty template profile are copied from
eidkit-ios **byte for byte**, including a `$id` that names the iOS repository and
is wrong for an artefact belonging to neither.

**Why not fix the URL.** Because a checksum can compare two byte-identical files
and cannot compare two nearly-identical ones. Correcting it on one side is
precisely the drift the copy exists to prevent. It is recorded as a known wart in
`SharedArtefactParityTest` and fixed on both platforms in one review, or not at
all.

---

## DECISION 4 — ktlint for `analyze`, and detekt deferred with a date

`war-council.yaml` offered either. ktlint 1.7.x was taken.

**Why.** detekt's last stable release is 1.23.8, which embeds a Kotlin 2.0
analysis front end; this project is on Kotlin 2.4.10, and detekt 2.0 is at
`alpha.6`. A smell detector that cannot parse the language version the code is
written in reports what it managed to read, which is the shape of a guard that is
trusted and does not work.

**What replaces the teeth detekt would have had**, because ktlint is a formatter
and `swiftlint --strict` is not:

* `explicitApi()` — Kotlin makes declarations public by default where Swift does
  not, so without this the surface `docs/API-NAMES.md` is a contract over would
  grow by accident and be ABI forever. It also forces an explicit return type on
  every public declaration.
* `allWarningsAsErrors` — a Kotlin compiler warning is invisible to a style
  linter and nobody fails on it. It has already earned its keep: it rejected a
  deprecated compiler flag and an always-true type check on the first build.

**Revisit when detekt 2.0 is stable.** `UnsafeCallOnNullableType` alone is worth
it: `!!` on card-supplied bytes is a remote-crash bug and ktlint does not look
for it.

---

## DECISION 5 — Contract names beat Kotlin convention, in two places

Enum entries are `lowerCamelCase` (`rsa`, `masterFile`, `sha256`) and namespace
members are `lowerCamelCase` (`StandardOperation.establishSession`). Kotlin
convention is `SCREAMING_SNAKE_CASE` for both and ktlint enforces it. Two rules
are disabled in `.editorconfig`, globally, with the reason written there.

**Why.** `docs/API-NAMES.md` rule 3: a name that differs between platforms is a
name someone will mistranslate, and the entire reason this library exists is that
two implementations of one protocol drifted apart. Disabled globally rather than
suppressed per site, because per-site suppressions would have to be added to
every future mirrored type, and one forgotten suppression would read as a
deliberate divergence.

**Cost.** Kotlin readers will find `rsa` and `establishSession` unidiomatic, and
two real ktlint rules are off for every file including ones with no mirror
obligation.

**This decision immediately caused, and then caught, a defect.** Mechanically
renaming the constants lowercased a WIRE value: `CredentialKind.pace("PACE")`
became `pace("pace")`, silently breaking JSON compatibility with the twin.
`MirroredNamesTest.profileWireFormatIsIdenticalByDefinition` failed and named the
value. That test is not decoration; it is the only thing standing between a
mechanical edit and a wire-format divergence.

---

## What was deliberately NOT done

* **No PACE, no secure messaging, no crypto, no CCID protocol, no certificate
  reading.** Every one is a stub raising `NotImplementedError`, with its
  reasoning, its format decisions and its known hazards written into the KDoc so
  the implementing wave inherits the argument and not just the signature.
* **No reader-session seam**, and it must never be built here.
* **No `ASN1Item` / `SimpleASN1DumpParser` equivalent.** EF.CardAccess decodes as
  real DER through BouncyCastle. The predecessor's `ASN1CardDumbParser` already
  does this correctly and is the better starting point.
* **No second certificate parser as a fallback.**
* **No union error type.** `EIDReader` throws three, documented as such, on both
  platforms or on neither.

## Where this platform is weaker than the twin, and it is not fixable by trying harder

`Sendable` has no Kotlin equivalent, and there is no JVM Thread Sanitizer on this
toolchain to fall back on. §1.1 is therefore enforced by **review** plus four
assertions in `ThreadSafetyContractTest`. iOS has a compiler and a test that pins
the conformance list. Say so in the report rather than implying parity.

`ByteArray` is the second half of the same problem: Swift's `[UInt8]` is a value
type and copies itself, a `ByteArray` does not, and no compiler will mention a
caller writing into an array it handed over. Every boundary in this repository
copies in and copies out, by hand, and one missed copy is a silent aliasing bug.
