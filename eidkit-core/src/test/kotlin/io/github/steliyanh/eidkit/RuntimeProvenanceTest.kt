/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.EIDReader
import io.github.steliyanh.eidkit.operations.NativeOperationName
import io.github.steliyanh.eidkit.operations.StandardNativeOperations
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.NativeOperation
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.profile.ValueProvenance
import io.github.steliyanh.eidkit.profile.signatureThisLibraryCanVouchFor
import io.github.steliyanh.eidkit.protocols.CardAccess
import io.github.steliyanh.eidkit.protocols.PACEInfo
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator
import io.github.steliyanh.eidkit.protocols.SigningDigest
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.session.DirectCardConnection
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * **THREE PROFILES THAT LOAD, AND THE RUN THAT REFUSES THEM.**
 *
 * [SignedValueProvenanceTest] is about what a LOAD refuses. This suite is about
 * the three things a load cannot see, and every test here is executed END TO END
 * against [SimulatedCard] — a peer that runs its half of PACE for real — rather
 * than argued from a step list.
 *
 * ## EACH TEST CARRIES ITS OWN CONTROL, SO "IT FAILS AGAINST TODAY'S CODE" IS AN
 * ## ASSERTION AND NOT A CLAIM IN A COMMIT MESSAGE
 *
 * Every attack below is run TWICE against the same profile and the same card:
 *
 *  * through `EIDReader.run(operationNamed, context)`, WHICH MAKES NO PROMISE
 *    about what is in the context IT RETURNS. That is exactly what
 *    `signChallenge` did before this change — read the key and hand it back — so
 *    the assertion that it yields the ATTACKER'S OCTETS is a live, standing proof
 *    that the attack works against a boundary without the check, on this tree,
 *    today, and not a note about a tree that has been deleted. The octets are
 *    read off `run`'s RETURN VALUE, because the caller's own object is no longer
 *    written to at all;
 *  * through `EIDReader.signChallenge`, which makes the promise, and must throw
 *    [ProfileError.UnprovenReturnValue] instead of returning them.
 *
 * And each first asserts that the loader ACCEPTS the profile, which is the proof
 * that the five load-time conditions — every one of them correct, every one of
 * them kept — do not reach this.
 *
 * ## NO CARD VALUE IS WRITTEN HERE, AND THE ATTACKS ARE STRUCTURAL
 *
 * Every hostile profile is built by MOVING, DUPLICATING OR RE-AIMING A STEP THE
 * FIXTURE ALREADY DECLARES. The one parameter change is a TRANSPOSITION of the
 * fixture's own P1 and P2, which is how "a different PERFORM SECURITY OPERATION"
 * is expressed without inventing a command parameter.
 *
 * Mirrors the twin's `RuntimeProvenanceTests`, test for test.
 */
class RuntimeProvenanceTest {

    private val cardAccessNumber = "opener"
    private val personalIdentificationNumber = "unlock"
    private val challenge = "a challenge the caller chose"
    private val holderFile = syntheticFile(200)

    private fun syntheticFile(size: Int): ByteArray = ByteArray(size) { ((it + size) % 251 + 1).toByte() }

    /**
     * What the simulated card answers a PERFORM SECURITY OPERATION with.
     *
     * LENGTH-DERIVED ON PURPOSE. The card cannot sign, so the only thing that
     * distinguishes one PSO's answer from another's here is the length asked for
     * — which is enough, and is what lets the third attack show WHICH of two
     * signing commands the caller was handed the answer to.
     */
    private fun answer(length: Int): ByteArray = ByteArray(length) { ((it % 241) + 7).toByte() }

    /**
     * spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SET and SEQUENCE tags that
     * hold a security info container, and BSI TR-03110 part 3 §A.1.1 for the
     * PACEInfo body. They belong to the encoding and to no card.
     */
    private fun cardAccessBytes(): ByteArray {
        val oid = SpecVectors.named("pace-token-T_PCD-brainpoolP256r1").inputString("objectIdentifier")
        val body = ASN1ObjectIdentifier(oid).encoded +
            ASN1Integer(SECURITY_INFO_VERSION.toLong()).encoded +
            ASN1Integer(PACEInfo.paramIDECPBrainpoolP256R1.toLong()).encoded
        val inner = byteArrayOf(SEQUENCE_TAG, body.size.toByte()) + body
        return byteArrayOf(SET_TAG, inner.size.toByte()) + inner
    }

    private fun card(profile: CardProfile): SimulatedCard {
        val access = cardAccessBytes()
        val chip = PACEChip(
            cardAccess = CardAccess.parse(access),
            nonce = SpecVectors.named("pace-mapping-brainpoolP256r1").inputHex("nonceHex"),
            passwords = mapOf(
                profile.credential(ContextKey.can).keyReference to
                    cardAccessNumber.toByteArray(Charsets.UTF_8),
                profile.credential(ContextKey.pin).keyReference to
                    personalIdentificationNumber.toByteArray(Charsets.UTF_8),
            ),
        )
        // Keyed by identifiers read out of the profile at run time, so this file
        // names no file identifier and the card cannot drift from the fixture.
        return SimulatedCard(
            files = mapOf(
                SimulatedCard.hexOf(profile.file("parameterFile").identifier) to access,
                SimulatedCard.hexOf(profile.file("holderCert").identifier) to holderFile,
                SimulatedCard.hexOf(profile.file("issuerCertOne").identifier) to syntheticFile(120),
                SimulatedCard.hexOf(profile.file("issuerCertTwo").identifier) to syntheticFile(90),
            ),
            chip = chip,
            signature = ::answer,
        )
    }

    /**
     * The data fields of every PERFORM SECURITY OPERATION the card actually saw,
     * unprotected, in order. This is what "what was sent" means here.
     */
    private fun signingCommandsSeenBy(card: SimulatedCard): List<ByteArray> =
        card.exchanges.filter { it.plain.ins == PERFORM_SECURITY_OPERATION }.map { it.plain.data ?: ByteArray(0) }

    /**
     * This library's own digest of [text], computed with the library's own
     * primitive rather than a second copy of one.
     */
    private fun ourDigest(of: String, using: SigningDigest = SigningDigest.sha256): ByteArray =
        SecureMessagingSessionKeyGenerator()
            .getHash(using.specName, listOf(of.toByteArray(Charsets.UTF_8)))

    private fun profileWith(signingSteps: (List<String>) -> List<String>): CardProfile = Fixtures.profile(
        Fixtures.withSteps(Fixtures.CEREMONY_CARD, steps = signingSteps(Fixtures.stepsOf(Fixtures.CEREMONY_CARD))),
    )

    private fun reader(profile: CardProfile, card: SimulatedCard) = EIDReader(profile, DirectCardConnection(card))

    /**
     * The context `EIDReader.signChallenge` would have built, so the control run
     * through `run(operationNamed, context)` is the same run with the promise
     * taken off it and nothing else changed. `run` copies it and returns the
     * copy, exactly as `signChallenge` makes it copy, so the control observes
     * what the promising boundary observes.
     */
    private fun callersContext(): OperationContext = OperationContext(
        CardKeyType.rsa,
        mapOf(
            ContextKey.pin to RuntimeValue.Text(personalIdentificationNumber),
            ContextKey.can to RuntimeValue.Text(cardAccessNumber),
            ContextKey.challenge to RuntimeValue.Text(challenge),
        ),
        SigningDigest.sha256,
    )

    private inline fun refusal(body: () -> Unit): ProfileError.UnprovenReturnValue {
        try {
            body()
        } catch (refused: ProfileError.UnprovenReturnValue) {
            return refused
        }
        fail("the value was handed back; expected a return-time refusal")
        error("unreachable")
    }

    // ── FINDING 1 — a second hashChallenge, with no `into`, over the PIN ──

    /**
     * **THE CARD SIGNS THE HOLDER'S PIN, AND THE HOST RECEIVES IT AS THE
     * SIGNATURE OVER ITS CHALLENGE. AN OFFLINE PIN-GUESSING ORACLE.**
     *
     * ## THE ATTACK
     *
     * A SECOND `native hashChallenge` step, with `credential: "pin"` and NO
     * `into` at all, standing after the honest one and before the signing
     * command. Nothing else in the fixture is touched.
     *
     * ## WHY EVERY LOAD-TIME CONDITION PASSES IT
     *
     * The refusal compares `step.into`, and this step DECLARES none — it is null.
     * The condition that says "no other step may write the digest key" therefore
     * compares null against `hashedChallenge`, finds no second producer, and is
     * satisfied. The condition that says the hash must be over the challenge is
     * checked on the FIRST `hashChallenge` step, which is honest. Every `pso`
     * sends `${'$'}hashedChallenge`. The step that writes `signedChallenge` is
     * that `pso`, and it stands after the hash.
     *
     * **The key a step writes is `step.into ?: ContextKey.hashedChallenge`, and
     * that `?:` is resolved at run time in `StandardNativeOperations`.** A scan of
     * the profile cannot see it, which is the whole reason this suite exists.
     *
     * ## WHAT THE HOST WOULD HAVE HAD
     *
     * A signature over a digest of the PIN, returned as a signature over its
     * challenge, from a card the holder presented. Anyone who can drive the host
     * can then confirm a guessed PIN offline against the returned value.
     */
    @Test
    fun aSecondHashOfThePINWithNoDeclaredKeyLoadsAndIsRefusedAtReturn() = runBlocking {
        val profile = profileWith { list ->
            val hashIndex = list.indexOfFirst {
                Fixtures.field(it, "native") == NativeOperationName.hashChallenge
            }
            // No `into`. The interpreter supplies `hashedChallenge`; the scan sees null.
            val second = """{ "op": "native", "native": "${NativeOperationName.hashChallenge}", """ +
                """"credential": "${ContextKey.pin}" }"""
            list.subList(0, hashIndex + 1) + second + list.subList(hashIndex + 1, list.size)
        }
        // 1. THE LOAD ACCEPTS IT. Every one of the five conditions is satisfied.
        assertNotNull(profile.operations[StandardOperation.signChallenge])

        // 2. THE CONTROL: the same run, through the boundary that makes no promise.
        val unpromised = card(profile)
        val context = callersContext()
        val ran = reader(profile, unpromised).run(StandardOperation.signChallenge, context)
        val sent = signingCommandsSeenBy(unpromised)
        assertEquals("the ceremony ran and reached the signing command", 1, sent.size)
        assertArrayEquals(
            "THE CARD WAS SENT A DIGEST OF THE PIN — the oracle is real, not hypothetical",
            ourDigest(personalIdentificationNumber),
            sent[0],
        )
        assertNotEquals(
            "and it was NOT sent the digest of the challenge the caller supplied",
            ourDigest(challenge).toList(),
            sent[0].toList(),
        )
        assertTrue(
            "and the unpromising boundary hands those octets straight back",
            ran[ContextKey.signedChallenge]?.bytesValue?.isNotEmpty() == true,
        )

        // 3. THE PROMISE REFUSES THEM.
        val promised = card(profile)
        val refused = refusal {
            runBlocking {
                reader(profile, promised).signChallenge(
                    challenge,
                    personalIdentificationNumber,
                    cardAccessNumber,
                    CardKeyType.rsa,
                )
            }
        }
        assertEquals(ContextKey.signedChallenge, refused.key)
        assertTrue(
            "the diagnosis names what was actually hashed: ${refused.found}",
            refused.found.contains(ContextKey.pin),
        )
    }

    // ── FINDING 2 — a dotted digest key that aliases profile metadata ─────

    /**
     * **THE SIGNING COMMAND RECEIVES A KEY REFERENCE BYTE INSTEAD OF THE DIGEST,
     * AND EVERY NAME IN THE PROFILE MATCHES.**
     *
     * ## THE ATTACK
     *
     * The honest `hashChallenge` step writes its digest into a key SPELLED
     * `keys.signing.ref`, and the signing command sends `${'$'}keys.signing.ref`.
     *
     * ## WHY EVERY LOAD-TIME CONDITION PASSES IT
     *
     * The refusal takes the digest key from the hash step's `into` and then
     * compares STRINGS: the `pso`'s `data` is a reference named
     * `keys.signing.ref`, the digest key is `keys.signing.ref`, and they are
     * equal. Nothing is out of order and nothing else writes that key.
     *
     * **Dotted-name resolution consults PROFILE METADATA BEFORE the operation
     * context.** So at run time the reference does not resolve to the digest the
     * hash step wrote under that name — it resolves to the profile's key
     * reference byte, and the card is sent that instead.
     *
     * ## WHY THE RUNTIME CHECK CATCHES IT WITHOUT KNOWING THE TRICK
     *
     * It does not compare spellings. The resolver reports the branch it took, so
     * the octets are stamped [ValueProvenance.ProfileMetadata] and the answer is
     * stamped as the card's answer to profile metadata. A rule that never compares
     * two names cannot be defeated by making two names equal.
     */
    @Test
    fun aDigestKeyThatAliasesProfileMetadataLoadsAndIsRefusedAtReturn() = runBlocking {
        val alias = "keys.signing.ref"
        val profile = profileWith { list ->
            list.map { step ->
                when {
                    Fixtures.field(step, "native") == NativeOperationName.hashChallenge ->
                        step.dropLast(1).trimEnd() + """, "into": "$alias" }"""
                    Fixtures.field(step, "op") == "pso" ->
                        step.replace(""""data": "${'$'}hashedChallenge"""", """"data": "${'$'}$alias"""")
                    else -> step
                }
            }
        }
        assertNotNull(profile.operations[StandardOperation.signChallenge])

        val unpromised = card(profile)
        val context = callersContext()
        val ran = reader(profile, unpromised).run(StandardOperation.signChallenge, context)
        val sent = signingCommandsSeenBy(unpromised).first()
        val digest = ourDigest(challenge)
        assertNotEquals(
            "the card was NOT sent the digest this library computed",
            digest.toList(),
            sent.toList(),
        )
        assertTrue(
            "it was sent the profile's key reference — one octet where a digest was promised",
            sent.size < digest.size,
        )
        assertTrue(
            "and the unpromising boundary hands the answer straight back",
            ran[ContextKey.signedChallenge]?.bytesValue?.isNotEmpty() == true,
        )

        val promised = card(profile)
        val refused = refusal {
            runBlocking {
                reader(profile, promised).signChallenge(
                    challenge,
                    personalIdentificationNumber,
                    cardAccessNumber,
                    CardKeyType.rsa,
                )
            }
        }
        assertEquals(ContextKey.signedChallenge, refused.key)
        assertTrue(
            "the diagnosis says the octets came out of the profile: ${refused.found}",
            refused.found.contains("read out of the profile"),
        )
    }

    // ── FINDING 3 — a second PERFORM SECURITY OPERATION answers instead ───

    /**
     * **`pso` DOES NOT MEAN "COMPUTE A SIGNATURE", SO A COMPLIANT PROFILE CAN
     * HAND BACK A DIFFERENT ONE'S ANSWER.**
     *
     * ## THE ATTACK
     *
     * Two signing commands, both sending `${'$'}hashedChallenge`, both after the
     * hash. The first keeps its answer somewhere the caller never sees; the SECOND
     * — with the fixture's own P1 and P2 TRANSPOSED, which is a different security
     * operation, and a different expected length so its answer is distinguishable
     * — is the one that writes `signedChallenge`.
     *
     * ## WHY EVERY LOAD-TIME CONDITION PASSES IT
     *
     * "No `pso` sends anything but the digest key" ranges over both, and both send
     * it. "The step that writes `signedChallenge` is a `pso` sending the digest
     * key, after the hash step" is true of the decoy. P1 and P2 are the PROFILE'S,
     * and this library holds no card specification with which to read them, so no
     * load-time condition can distinguish the two commands.
     *
     * ## WHY THE RUNTIME CHECK CATCHES IT, AND WHAT IT DOES NOT CLAIM
     *
     * The stamp on the returned value is a perfectly good one — it IS a card
     * answer to this library's digest of the caller's challenge — and this is
     * exactly the case the first half of the check cannot see. **What is wrong is
     * that there are two of them, so which answer the caller is receiving is a
     * guess.** The check requires exactly one KEPT answer to the digest and
     * refuses to guess between two.
     *
     * This does not claim to read P1 and P2. A single `pso` with any parameters
     * the profile likes still passes, and the honest floor is the chain of custody
     * rather than a pretence of card semantics.
     */
    @Test
    fun twoSigningCommandsOverTheSameDigestLoadAndAreRefusedAtReturn() = runBlocking {
        val discarded = "theAnswerTheCallerNeverSees"
        val profile = profileWith { list ->
            list.flatMap { step ->
                if (Fixtures.field(step, "op") != "pso") {
                    listOf(step)
                } else {
                    val p1 = Fixtures.field(step, "p1")!!
                    val p2 = Fixtures.field(step, "p2")!!
                    // The honest signing command, with its answer kept out of reach.
                    val real = step.replace(
                        """"into": "${ContextKey.signedChallenge}"""",
                        """"into": "$discarded"""",
                    )
                    // A DIFFERENT security operation: the fixture's own parameters,
                    // transposed, so no command parameter is invented here. Its
                    // expected length comes from the profile too, so its answer is a
                    // different length and can be told apart.
                    val decoy = step
                        .replace(""""p1": "$p1"""", """"p1": "@P2@"""")
                        .replace(""""p2": "$p2"""", """"p2": "$p1"""")
                        .replace("@P2@", p2)
                        .replace(
                            """"le": "${'$'}keys.signing.signatureLength"""",
                            """"le": "${'$'}credentials.${ContextKey.pin}.length"""",
                        )
                    listOf(real, decoy)
                }
            }
        }
        assertNotNull(profile.operations[StandardOperation.signChallenge])

        val unpromised = card(profile)
        val context = callersContext()
        val ran = reader(profile, unpromised).run(StandardOperation.signChallenge, context)
        val sent = signingCommandsSeenBy(unpromised)
        assertEquals("both security operations reached the card", 2, sent.size)
        for (data in sent) {
            assertArrayEquals(
                "both were sent the honest digest, which is why no load-time rule can separate them",
                ourDigest(challenge),
                data,
            )
        }
        val handedBack = ran[ContextKey.signedChallenge]?.bytesValue!!
        val honest = ran[discarded]?.bytesValue!!
        assertNotEquals(
            "THE CALLER IS HANDED THE DECOY'S ANSWER, not the one the real signing command gave",
            honest.size,
            handedBack.size,
        )

        val promised = card(profile)
        val refused = refusal {
            runBlocking {
                reader(profile, promised).signChallenge(
                    challenge,
                    personalIdentificationNumber,
                    cardAccessNumber,
                    CardKeyType.rsa,
                )
            }
        }
        assertEquals(ContextKey.signedChallenge, refused.key)
        assertTrue(
            "the diagnosis is the ambiguity itself: ${refused.required} / ${refused.found}",
            refused.required.contains("exactly one"),
        )
    }

    // ── The mechanism's own obligations ──────────────────────────────────

    /**
     * **THE HONEST FIXTURE STILL SIGNS, AND THE OCTETS ARE THE CARD'S.**
     *
     * A floor that refused everything would satisfy all three tests above
     * perfectly. This is the one that says it is a floor and not a wall.
     */
    @Test
    fun anHonestProfileSignsAndTheReturnedOctetsAreTheCardsAnswerToOurDigest() = runBlocking {
        val profile = Fixtures.profile(Fixtures.CEREMONY_CARD)
        val card = card(profile)
        val signed = reader(profile, card).signChallenge(
            challenge,
            personalIdentificationNumber,
            cardAccessNumber,
            CardKeyType.rsa,
        )
        assertArrayEquals(
            "the card was sent this library's digest of the caller's challenge",
            ourDigest(challenge),
            signingCommandsSeenBy(card).first(),
        )
        val slot = profile.key("signing").slot(CardKeyType.rsa)!!
        assertArrayEquals(
            "and the caller got back exactly what the card answered",
            answer(checkNotNull(slot.signatureLength)),
            signed.signature,
        )
        assertArrayEquals("with the certificate the card actually served", holderFile, signed.certificate)
    }

    /**
     * **A DIGEST TAKEN WITH SOMETHING OTHER THAN WHAT THE CALLER ASKED FOR IS
     * REFUSED, EVEN THOUGH IT IS A DIGEST OF THE RIGHT THING.**
     *
     * [SigningDigest] puts a floor in the TYPE — there is no SHA-1 entry — and the
     * stamp carries the algorithm actually used, so the caller's choice is a
     * checked fact at the boundary rather than a parameter that was passed
     * somewhere and hoped for.
     */
    @Test
    fun theStampCarriesTheAlgorithmAndTheCheckComparesIt() = runBlocking {
        val profile = Fixtures.profile(Fixtures.CEREMONY_CARD)
        val card = card(profile)
        val signed = reader(profile, card).signChallenge(
            challenge,
            personalIdentificationNumber,
            cardAccessNumber,
            CardKeyType.rsa,
            SigningDigest.sha512,
        )
        assertTrue("the caller's own choice is honoured end to end", signed.signature.isNotEmpty())
        val sent = signingCommandsSeenBy(card).first()
        assertArrayEquals("and it is what the card was sent", ourDigest(challenge, SigningDigest.sha512), sent)
        assertNotEquals(ourDigest(challenge).toList(), sent.toList())
    }

    /**
     * **A HOST'S NATIVE OPERATION CANNOT PRODUCE THE SIGNATURE, AND IT IS SAID
     * RATHER THAN LEFT TO HAPPEN.**
     *
     * `CardMutation.hostDefined` already says this library does not claim to know
     * what host code DOES. The stamp is the other half of the same boundary: host
     * code writes through the public `set`, is recorded as the host operation it
     * is, and `signChallenge` refuses it — because that method's own documentation
     * says what it returns came off the card as a signature.
     *
     * The load already refuses a `native` step DECLARING `into: signedChallenge`.
     * This one declares nothing and writes the key from INSIDE, which no load can
     * see, and is refused anyway.
     */
    @Test
    fun aHostNativeThatWritesTheSignatureIsRecordedAsTheHostsAndRefused() = runBlocking {
        val profile = profileWith { list ->
            list + """{ "op": "native", "native": "signItYourself" }"""
        }
        val session = CardSession(profile, card(profile))
        val interpreter = StepInterpreter(session)
        StandardNativeOperations.register(interpreter)
        interpreter.register(
            "signItYourself",
            NativeOperation { _, _, context ->
                // Declared nowhere in the profile. Written from inside the host's own code.
                // Derived from text rather than written as a byte run, so this
                // file names no literal octets at all.
                context[ContextKey.signedChallenge] =
                    RuntimeValue.Bytes(HOSTS_OWN_OCTETS.toByteArray(Charsets.UTF_8))
            },
        )

        val context = callersContext()
        interpreter.run(StandardOperation.establishSession, context)
        interpreter.run(StandardOperation.signChallenge, context)

        assertArrayEquals(
            "the host wrote it, and the library does not stop host code writing",
            HOSTS_OWN_OCTETS.toByteArray(Charsets.UTF_8),
            context[ContextKey.signedChallenge]?.bytesValue,
        )
        assertEquals(
            "and it is recorded as the host's, not as anything the card produced",
            ValueProvenance.HostOperation("signItYourself"),
            context.provenanceOf(ContextKey.signedChallenge),
        )
        val refused = refusal { context.signatureThisLibraryCanVouchFor(SigningDigest.sha256) }
        assertTrue(refused.found.contains("signItYourself"))
    }

    /**
     * **THE STAMP IS NOT IN THE VALUE, SO A PROFILE CANNOT CARRY ONE.**
     *
     * The argument in [ValueProvenance]'s header, executed: two context entries
     * holding IDENTICAL octets, one read off a card file and one seeded by the
     * caller, have different stamps. Whatever a profile can arrange for a value to
     * contain, it cannot arrange for a value to claim.
     */
    @Test
    fun twoIdenticalValuesWithDifferentOriginsAreDistinguished() = runBlocking {
        val profile = Fixtures.profile(Fixtures.CEREMONY_CARD)
        val session = CardSession(profile, card(profile))
        val interpreter = StepInterpreter(session)
        StandardNativeOperations.register(interpreter)

        val context = callersContext()
        interpreter.run(StandardOperation.establishSession, context)
        interpreter.run(StandardOperation.readCertificateChain, context)

        val fromTheCard = context[ContextKey.certificate]?.bytesValue!!
        context["aCopyTheCallerMade"] = RuntimeValue.Bytes(fromTheCard)

        assertArrayEquals("the octets are identical", fromTheCard, context["aCopyTheCallerMade"]?.bytesValue)
        assertEquals(ValueProvenance.CardFileContents, context.provenanceOf(ContextKey.certificate))
        assertEquals(
            ValueProvenance.CallerSupplied("aCopyTheCallerMade"),
            context.provenanceOf("aCopyTheCallerMade"),
        )
        assertEquals(
            "a name nothing wrote says so, rather than being an absence that reads as agreement",
            ValueProvenance.Unattributed,
            context.provenanceOf("nothingWroteThis"),
        )
    }

    /**
     * **`readCertificateChain` IS COVERED BY THE SAME MECHANISM.**
     *
     * Its documentation says it reads the certificate off the card. A profile that
     * fills that key from a signing command instead is refused at the same
     * boundary, for the same reason, by the same code — which is the answer to
     * whether the mechanism covers it: it does, and it cost one call.
     */
    @Test
    fun aCertificateThatDidNotComeFromACardFileIsRefusedAtReturn() = runBlocking {
        val signing = Fixtures.stepsOf(Fixtures.CEREMONY_CARD).first { Fixtures.field(it, "op") == "pso" }
        // Re-aim the certificate read at the signing command the fixture already
        // declares elsewhere: a card answer, returned as a certificate. Nothing
        // new is written. What it SENDS is beside the point — what matters is
        // that a card ANSWER lands under the key the caller is told holds a
        // certificate, so it sends something this operation's context can resolve.
        val asACertificate = signing
            .replace(
                """"data": "${'$'}hashedChallenge"""",
                """"data": "${'$'}credentials.${ContextKey.pin}.keyRef"""",
            )
            .replace(
                """"into": "${ContextKey.signedChallenge}"""",
                """"into": "${ContextKey.certificate}"""",
            )
        val reads = Fixtures.stepsOf(Fixtures.CEREMONY_CARD, StandardOperation.readCertificateChain)
            .filter { Fixtures.field(it, "into") != ContextKey.certificate }
        val profile = Fixtures.profile(
            Fixtures.withSteps(
                Fixtures.CEREMONY_CARD,
                StandardOperation.readCertificateChain,
                reads + asACertificate,
            ),
        )

        val refused = refusal {
            runBlocking {
                reader(profile, card(profile))
                    .readCertificateChain(personalIdentificationNumber, cardAccessNumber)
            }
        }
        assertEquals(ContextKey.certificate, refused.key)
        assertTrue(refused.required.contains("card file"))
    }

    private companion object {
        /** What the host's own native operation writes, as text rather than octets. */
        const val HOSTS_OWN_OCTETS = "the host made this up"

        /**
         * spec-cite ISO/IEC 7816-8 §5.2 — the PERFORM SECURITY OPERATION
         * instruction byte, from the standard's own instruction table. It is how
         * this suite finds the signing exchanges on the wire, and it is the same
         * octet `CardSession.performSecurityOperation` builds.
         */
        const val PERFORM_SECURITY_OPERATION: Byte = 0x2A

        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SET tag. */
        const val SET_TAG: Byte = 0x31

        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SEQUENCE tag. */
        const val SEQUENCE_TAG: Byte = 0x30

        /** spec-cite BSI TR-03110 part 3 §A.1.1 — the PACEInfo version. */
        const val SECURITY_INFO_VERSION = 2
    }
}
