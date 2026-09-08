# The Android twin's cryptographic half

**Date:** 2026-09-07
**Squad:** Necromancer
**Scope:** the twenty crypto stubs across four files, plus the primitives they
stand on and the shared corpus that judges them. Seven commits, gates green at
each.

---

## DECISION — the corpus is a SHARED ARTEFACT, pinned by digest, and it lives at
## the repository root

`Fixtures/spec-known-answer-vectors.json` is byte-identical to
`eidkit-ios/Tests/EIDKitTests/Fixtures/spec-known-answer-vectors.json` and
`SpecVectorCorpusTest` pins its SHA-256 —
`3dd6e6cb8f484538d0191c9b1727243ad9487ce36f7553274ad6768ceba1b462` — exactly as
`SharedArtefactParityTest` pins the schema and the template profile.

**Why a digest and not a second corpus.** Two implementations that agree with
each other can be wrong together; the only thing that says otherwise is a
spec-derived oracle that is the SAME FILE on both sides. A corpus that drifts is
worse than no corpus, because it looks like a check. If a vector ever needs
changing it changes in both repositories in one review, at which point BOTH pins
fail until both are updated. That is the mechanism, not a side effect.

**Why the repository root and not `eidkit-core/src/test/resources/`.** The
constants gate's `unexplainedByteRun` rule is scoped to `eidkit-*/src/`, and this
file is nothing but published known-answer vectors — RFC 4493 keys and messages,
SP 800-38A blocks, the ICAO Appendix D transcript, document edition years.
Scanned there it produces **668 findings and not one is a card constant**
(measured). That is the schema's situation exactly and it gets the schema's
answer, which `tools/card-constants.rules` already states in its own words: the
digest is the stronger control, because a byte-run scan can be argued with and a
digest cannot. **No rule was widened.** The reasoning is written into the rules
file beside the schema's, and a `resources.srcDir` in
`eidkit-core/build.gradle.kts` makes the file a test resource without a second
copy.

**The tradeoff, in three lines.** The alternative was to keep it under `src/` and
add a path exclusion to the run rule. That is a gate edit to make a finding go
away, which is the thing the rules file forbids in the sentence above the one it
would have edited. Placing the artefact where the rule's scope already ends costs
three lines of Gradle and edits no gate.

---

## DECISION — the order was most-oracle-first, and everything inherited a checked
## primitive

`MessageAuthentication` + `SymmetricCrypto` → key derivation → `SecureMessaging`
→ PACE → certificates. 58 of the 94 vectors are AES-CMAC from RFC 4493 and
SP 800-38B, so the first commit had the strongest oracle available and every
commit after it stood on primitives that had already been judged.

---

## DECISION — the lightweight API, not `javax.crypto.Cipher`

Every engine is constructed by TYPE — `AESEngine`, `DESedeEngine`, `DESEngine`,
`CBCBlockCipher`, `CMac` — and never selected by a transformation string such as
`"DESede/CBC/NoPadding"`.

**Why.** Defect 8 of the iOS rewrite was two cipher-NAME tables that drifted
apart, so a key length one accepted the other rejected and a card presenting the
spelling `3DES` could not open a session. A string that selects an algorithm is a
table waiting to disagree with another table; a constructor is not. It also
removes the question of WHICH installed JCE provider answered — a real question
on Android, where the platform ships a stripped BouncyCastle of its own under the
same name. "BouncyCastle, and only BouncyCastle" (war-council.yaml) means the one
this module depends on, reached without a provider lookup.

**The cost.** The lightweight API has no padding, no key-length checking and no
mode-parameter validation of its own, so all three are written by hand in
`runBlockCipher`. That is more code than a `Cipher.getInstance` call — and it is
where four of the nine defects are answered, in one place instead of six.

---

## The nine defects, and where each is answered

| # | Where it is answered | How it is proven |
| --- | --- | --- |
| 1 Triple-DES read 16 octets over an 8-octet key | `runBlockCipher` validates the key length before an engine sees it; `tripleDESKeyBundle` refuses a length that is neither form | `tripleDESAcceptsExactlyTheTwoPublishedKeyLengths` enumerates 0…32 and asserts the accepted set is `{16, 24}`. The defect RETURNED a value, so the fix has to be that there is no value |
| 2 mapping scalar copied into the returned domain parameters | the mapping returns `ECDomainParameters`, which has no field a scalar could live in; a key pair is a separate type | `theMappedParametersCarryNoPrivateScalar` asserts it BY TYPE — it enumerates the declared fields and requires each to be a public curve parameter |
| 3 retail MAC checksummed a prefix | `desMAC` refuses a non-whole-blocks input and a short key rather than correcting them | `theRetailMacRefusesAnInputThatIsNotWholeBlocks` |
| 4 DO'97' truncated Le to its low octet | `encodedExpectedLength` encodes at full width and refuses what no Le field can express | `theExpectedLengthReachesDO97AtItsFullWidth` at 1, 255, 256, 257, 1024, 65535, 65536 |
| 5 length form chosen from Le alone | `assembleProtectedCommand` reads the data field too | `aLargeBodyForcesTheExtendedFormAndTheResultParses` asserts the output RE-PARSES; a length assertion alone would not catch bytes that are not an APDU |
| 6 `Le == 0` read as "no Le" | `expectedResponseLength` applies ISO 7816-4 §5.1: 0x00 means 256 | `anExpectedLengthOfZeroMeansTheMaximumAndKeepsDO97`, with the genuinely-absent case beside it so the assertion is a distinction |
| 7 `desDecrypt` accepted an IV and passed NULL | the parameter is nullable with NO DEFAULT and is passed straight through; an IV supplied in ECB is REFUSED | `desDecryptUsesTheInitialisationVectorAndRefusesTheTwoMistakes` |
| 8 two cipher-name tables disagreed | one `DerivedKeySpecification`, and no transformation strings anywhere | `everyCipherSpellingResolvesToOneKey` drives DESede/DESEDE/desede/3DES/3des at 112 and 128 bits to one published key; `everyAdvertisedIdentifierResolvesConsistently` requires the OID digest table and the derivation's digest inference to agree on all nineteen identifiers |
| 9a 3DES derivation omitted the parity adjustment | `oddParityAdjusted` closes `deriveKey` | `theTripleDESDerivationEndsOnTheParityAdjustment` asserts the published value, that it is NOT the digest prefix, that only parity bits moved, and that every octet is odd-parity |
| 9b SSC was 8 octets under AES | the counter is stored at `counterWidth(algorithm)` and `incrementedCounter` carries across the stored octets | `theCounterCarriesAcrossItsFullWidthAndWrapsOnlyAtIt` starts at the eight-octet boundary and watches the carry reach the ninth |

**Two of these are easier to reintroduce in Kotlin than they were in Swift, and
both are named at the code rather than merely avoided.**

* Defect 7. `iv: ByteArray = ByteArray(8)` compiles, reads innocently and
  silently supplies a zero vector to every caller who forgets. Swift's optional
  made the omission visible; a Kotlin default hides it. Hence: nullable, no
  default, and both mistakes refused.
* Defect 9b. Folding the counter into a `Long` is the obvious Kotlin spelling and
  is an eight-octet counter whatever the cipher. The increment walks the stored
  octets instead.

---

## DECISION — the private-key seam, and its three safety properties

`PACEPrivateKeySource` supplies the two — and only the two — values TR-03110-3
§3.2.2 and §3.2.3 require to be random. It is safe for three reasons, each
independently answering a different objection:

1. **Internal.** `PACEHandler.privateKeySource` is not public. No consumer of
   this library can reach it.
2. **The default is the CSPRNG and is what production runs.** `random` returns
   null for both roles, which is the generate-at-random path.
   `theDefaultPrivateKeySourceDrawsFromTheCSPRNG` asserts it, and
   `twoRunsWithTheDefaultSourceSendDifferentMappingKeys` asserts the consequence.
3. **Using it is loud.** Every supplied scalar is logged at error level, by role,
   with no key material in the message.

The password key is deliberately NOT in the seam: it is derived by a published
function and is already pinned by the corpus, so a seam would reveal nothing
about it and endanger everything.

**The tradeoff, in three lines.** Without it, `doPACE` draws two random keys, the
published ceremony cannot be driven through it at all, and the ORDER the data
objects are exchanged in is pinned by nothing. A seam is a small permanent hazard
bought for a permanent check. The three properties above are the price of making
that trade honestly.

**What the replay proves.** `SpecPACECeremonyReplayTest` drives the real `doPACE`
against a scripted chip answering with the document's values and asserts four
GENERAL AUTHENTICATE round trips after MSE:Set AT with only the last flagged, the
terminal's mapping key in DO'81', its ephemeral key in DO'83' — which can only
equal the published value if the nonce was recovered bit for bit, because the
generator it multiplies was mapped from the published s — its token in DO'85',
and, through behaviour rather than a getter, that the session reaching secure
messaging carries the published keys counting from zero. Three mutations are
caught: a counter starting at one, a wrong chip token, and any of the four chip
data objects under a neighbouring tag.

**One value in the replay is not the document's and the test says so.** The
published K_pi comes from an MRZ password by way of a SHA-1 seed; `doPACE`
derives from the password's own octets. The chip therefore enciphers the
document's nonce under the key the chosen password derives. The published K_pi
and its ciphertext are pinned separately.

---

## Where this platform DIVERGES from the twin, and why

Four, all recorded in `docs/API-NAMES.md` as well.

1. **Finite-field PACE is refused before step 2, not at step 3.** The named step
   in the error and the reason a caller sees are identical — `keyExchange`, "the
   key exchange is implemented for elliptic curves only". iOS implements the
   finite-field mapping and refuses two steps later. Implementing a mapping whose
   only consumer immediately refuses would be exactly the untested branch on the
   most security-sensitive page that the declared boundary exists to avoid.
2. **`deriveKey` returns `ByteArray`, not the scaffold's `SecretKey`.** Every
   consumer is a byte-level primitive; a `SecretKeySpec` needs a JCE
   algorithm-name string, which is the coupling defect 8 is about. The octets are
   identical to the twin's.
3. **`getParameterSpec()` returns `String`, not the scaffold's `Any`.** The twin
   returns an OpenSSL NID; the Kotlin equivalent of a NID is the curve's standard
   name. `Any` would force a cast to a BouncyCastle type, and no BouncyCastle type
   may appear in this library's signatures.
4. **`desEncrypt`/`desDecrypt` refuse an initialisation vector in ECB** where the
   twin silences it. Both callers pass null, so nothing reachable differs; what
   differs is what happens to the next caller who is wrong.

---

## Where this platform is WEAKER than the twin, said plainly

* **The `bouncycastle`-provenance vectors are weaker evidence HERE.** On iOS
  BouncyCastle was a vector generator in a scratch harness and OpenSSL was the
  implementation, so those vectors were an independent oracle. Here BouncyCastle
  is the shipped provider: they pin the wiring, the encodings and the argument
  order, but they are not independent evidence about a primitive.
  `secureMessagingAES` is the one group with no published anchor at all — the
  corpus says so in its own `example` field — and
  `onlyTheAESSecureMessagingGroupLacksAPublishedAnchor` names it so a second
  cannot appear quietly.
* **The certificate reader's NAME and ALGORITHM tables are this platform's own.**
  The twin renders them through OpenSSL's `OBJ_nid2sn` and `OBJ_nid2ln`.
  BouncyCastle spells some differently — `SERIALNUMBER` where OpenSSL says
  `serialNumber` — so the tables here are written to OpenSSL's spelling, and
  **nothing in this repository can prove the two agree.** The tests pin this
  platform's rendering so it cannot drift silently; agreement needs real
  certificates on both platforms and belongs on the proof ladder's card rung.
* **No card proof.** A green CI run is not card proof and must never be described
  as such.

---

## A defect found by the port itself

`CardCertificateTest.singleOctetCorruptionNeverEscapesUntyped` failed on its
first run at octet 33 of a well-formed certificate, with an
`IllegalArgumentException` from `X500Name.getInstance` escaping a `decode` that
had already returned. **BouncyCastle's `Certificate` is LAZY**: `getInstance`
accepts a SEQUENCE of the right shape and the accessors decode their members on
first read. Field extraction now happens inside the guard. This is the exact
Kotlin/BouncyCastle analogue of the hazard the type's KDoc already named for
`ASN1InputStream`, and it was found by a matrix rather than by reading.

---

## A process defect found by the gate, and the history rewrite it forced

`tools/no-card-constants.sh --tree` scans `git ls-files`, so a NEW FILE THAT IS
NOT YET STAGED IS NOT SCANNED. Five of this wave's commits were checked with a
tree scan run before `git add`, and each therefore shipped legitimate
specification citations without their `spec-cite` markers. The `--history` half
of the gate caught every one.

Every finding was a published ISO 7816-4, ICAO 9303, TR-03110, RFC 4514, RFC 5280
or ETSI citation, or an invented fixture value; not one was card knowledge. The
six affected commits were UNPUSHED, from this session, and were rebuilt with the
markers in place, so the gate is clean over the working tree and over every
commit reachable from any ref. The backup branch `session-backup-dirty-history`
holds the original six and should be deleted once this is reviewed.

**The lesson, for the next wave: `git add -A` BEFORE running the constants gate,
and run the gate WITHOUT `--tree` so history is checked too.**

---

## What was NOT done

* **No vector adjusted, no expectation relaxed.** Where the implementation
  disagreed with a vector, the implementation was wrong and was fixed — twice:
  the Triple-DES two-key form the document prints, and the response construction
  in the Appendix D replay.
* **No gate weakened.** Every finding was answered with an inline `spec-cite`
  marker naming a clause, or with an allowlist entry naming an exact path and an
  exact value. Two entries were added, both about the test that pins the corpus.
* **The card session, the operations layer and the two platform transports are
  still stubs**, exactly as the mission scoped them. They are wiring, not
  cryptography.
* **Nothing pushed, no remote created.**
