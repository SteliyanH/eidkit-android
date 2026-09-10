/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.hashAlgorithm
import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.EIDReader
import io.github.steliyanh.eidkit.operations.StandardNativeOperations
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.ProfileStepKind
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.profile.ValueProvenance
import io.github.steliyanh.eidkit.profile.signatureThisLibraryCanVouchFor
import io.github.steliyanh.eidkit.protocols.CardAccess
import io.github.steliyanh.eidkit.protocols.HashAlgorithm
import io.github.steliyanh.eidkit.protocols.PACEInfo
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator
import io.github.steliyanh.eidkit.protocols.SigningDigest
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.session.CardSessionStatus
import io.github.steliyanh.eidkit.session.DirectCardConnection
import io.github.steliyanh.eidkit.transport.CardTransportChain
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * **THE FULL CEREMONY, END TO END, OVER A TRANSPORT.**
 *
 * `EIDReader.signChallenge` in, a signature out, and every layer of the library
 * in between: the connection, the operations layer, the step interpreter, the
 * three native operations, the PACE ceremony, the card session's eleven
 * commands, the APDU codec and the decorator chain with secure messaging inside
 * it. Nothing is stubbed and nothing is scripted — [SimulatedCard] answers
 * `transceive` and runs the chip's half of PACE for real, so the two sides agree
 * because the protocol worked.
 *
 * **THIS HAD NEVER RUN ON EITHER PLATFORM.** The twin's ceremony test — and this
 * repository's `SpecPACECeremonyReplayTest` — drives `doPACE` against a
 * `PACEChannel` double, one layer above the wire. That pins the ARITHMETIC and
 * the ORDER against the published worked example, which is the right anchor for
 * them and reaches nothing below `PACEChannel`. This reaches everything below
 * it, and the two together are the whole path.
 *
 * ## WHAT IS ANCHORED WHERE, SAID PLAINLY
 *
 * The cryptography is anchored by the 94-vector corpus and by the replay suite,
 * not here: this chip draws random ephemeral keys, exactly as the terminal does,
 * so no value in the ceremony is a published one. **What this suite is evidence
 * about is the WIRING** — that the profile's step list drives the right commands
 * in the right order, that the credential gate holds, that secure messaging
 * comes on and stays on, and that the results land in the context under the
 * names the contract gives them.
 */
class CeremonyTest {

    // ── The card this ceremony runs against ───────────────────────────────

    private val profile: CardProfile = Fixtures.profile(Fixtures.CEREMONY_CARD)

    /** Invented, six characters, and shaped like no card's credential. */
    private val cardAccessNumber = "opener"
    private val personalIdentificationNumber = "unlock"
    private val challenge = "a challenge to be signed"

    private val holderCertificate = syntheticFile(size = 220)
    private val issuerCertificateOne = syntheticFile(size = 180)
    private val issuerCertificateTwo = syntheticFile(size = 140)

    /**
     * A file of computed octets, distinguished by its LENGTH and ending on a
     * non-zero one so a whole-file read has nothing of its own to trim.
     *
     * Computed rather than written, and seeded from the size, so no octet of it
     * appears in this file and no two files share a prefix.
     */
    private fun syntheticFile(size: Int): ByteArray = ByteArray(size) { ((it + size) % 251 + 1).toByte() }

    /**
     * EF.CardAccess, synthesised: the worked example's protocol object
     * identifier and its curve, and nothing else.
     *
     * spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SET and SEQUENCE tags that
     * hold a security info container. They belong to the encoding and to no card.
     */
    private fun cardAccessBytes(): ByteArray {
        val oid = SpecVectors.named("pace-token-T_PCD-brainpoolP256r1").inputString("objectIdentifier")
        val body = ASN1ObjectIdentifier(oid).encoded +
            ASN1Integer(SECURITY_INFO_VERSION.toLong()).encoded +
            ASN1Integer(PACEInfo.paramIDECPBrainpoolP256R1.toLong()).encoded
        val inner = byteArrayOf(SEQUENCE_TAG, body.size.toByte()) + body
        return byteArrayOf(SET_TAG, inner.size.toByte()) + inner
    }

    /** The signature the card answers a PERFORM SECURITY OPERATION with. */
    private fun signatureOf(length: Int): ByteArray = ByteArray(length) { ((it % 241) + 7).toByte() }

    private fun card(): SimulatedCard {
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
        return SimulatedCard(
            // KEYED BY THE PROFILE'S OWN IDENTIFIERS, read at run time. Nothing
            // in this file names a file identifier, so the card and the profile
            // cannot drift apart and neither carries card knowledge.
            files = mapOf(
                SimulatedCard.hexOf(profile.file("parameterFile").identifier) to access,
                SimulatedCard.hexOf(profile.file("holderCert").identifier) to holderCertificate,
                SimulatedCard.hexOf(profile.file("issuerCertOne").identifier) to issuerCertificateOne,
                SimulatedCard.hexOf(profile.file("issuerCertTwo").identifier) to issuerCertificateTwo,
            ),
            chip = chip,
            signature = ::signatureOf,
        )
    }

    // ── The ceremony ──────────────────────────────────────────────────────

    /**
     * **`establishSession` THEN `signChallenge`, WITH THE CARD ACCESS NUMBER
     * CHAINED INTO THE PIN.**
     *
     * Two PACE runs, the second travelling inside the first one's secure
     * channel, then six more steps of the signing operation — all of them
     * protected. `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 1: that chaining
     * lived in three Android view models and inside `EIDReader.startReading` on
     * iOS. It is declared once, in one profile, and this is it running.
     */
    @Test
    fun theWholeCeremonyRunsOverATransport() = runBlocking {
        val card = card()
        val connection = DirectCardConnection(card)
        val reader = EIDReader(profile, connection)

        val signed = reader.signChallenge(
            challenge = challenge,
            pin = personalIdentificationNumber,
            can = cardAccessNumber,
            keyType = CardKeyType.rsa,
        )

        // ── The results, under the names the contract gives them ──────────
        val signatureLength = checkNotNull(profile.key("signing").slot(CardKeyType.rsa)).signatureLength
        assertArrayEquals("the signature the card produced", signatureOf(signatureLength), signed.signature)
        assertArrayEquals("the holder's certificate", holderCertificate, signed.certificate)
        assertEquals("the chain is a SEQUENCE, not a concatenation", 2, signed.certificateChain.size)
        assertArrayEquals(issuerCertificateOne, signed.certificateChain[0])
        assertArrayEquals(issuerCertificateTwo, signed.certificateChain[1])

        // ── PACE ran TWICE, in the profile's order ────────────────────────
        assertEquals("two PACE ceremonies completed", 2, card.completedPACERuns)
        assertEquals(
            "the card access number first, then the PIN — the profile's order",
            listOf(
                profile.credential(ContextKey.can).keyReference,
                profile.credential(ContextKey.pin).keyReference,
            ),
            card.announcedCredentials.toList(),
        )

        // ── The status the host was given ─────────────────────────────────
        assertEquals(
            "establishing, then the operation NAMED — never categorised",
            listOf(
                CardSessionStatus.EstablishingSecureChannel,
                CardSessionStatus.Running(StandardOperation.signChallenge),
            ),
            connection.statuses,
        )

        // ── SECURE MESSAGING CAME ON AND STAYED ON ────────────────────────
        //
        // The chip refuses a command whose checksum does not verify, so every
        // exchange marked protected is one it authenticated. What is asserted
        // here is the BOUNDARY: nothing before the first ceremony completed was
        // protected, and NOTHING AFTER IT WAS NOT.
        val exchanges = card.exchanges
        val firstProtected = exchanges.indexOfFirst { it.wasProtected }
        assertTrue("some exchange was protected", firstProtected >= 0)
        assertTrue(
            "every exchange after the channel came up is protected",
            exchanges.drop(firstProtected).all { it.wasProtected },
        )
        assertTrue(
            "nothing before it was",
            exchanges.take(firstProtected).none { it.wasProtected },
        )

        // ── THE SIGNED VALUE IS THE DIGEST THE CALLER CHOSE ───────────────
        //
        // §2.4 row 4: the rule had two homes across the two platforms. The
        // PERFORM SECURITY OPERATION's data field is recomputed here
        // independently rather than read back out of the library, so a native
        // operation that hashed with the wrong digest — or hashed the wrong
        // thing — fails this.
        //
        // IT USED TO BE RECOMPUTED WITH THE KEY-DERIVATION RULE, WHICH IS THE
        // DEFECT THIS TEST NOW GUARDS. ICAO 9303-11 §9.7.1 selects SHA-1 for
        // this card's cipher, and that value is computed below and asserted to
        // be DIFFERENT, so the two can never silently converge again.
        val generator = SecureMessagingSessionKeyGenerator()
        val expectedHash = generator.getHash(
            SigningDigest.default.specName,
            listOf(challenge.toByteArray(Charsets.UTF_8)),
        )
        val pso = checkNotNull(exchanges.lastOrNull()) { "the ceremony sent nothing" }
        assertArrayEquals("the hashed challenge reached the card", expectedHash, pso.plain.data)
        assertEquals("and it asked for a signature of the profile's length", signatureLength, pso.plain.le)

        val info = checkNotNull(CardAccess.parse(cardAccessBytes()).paceInfo)
        val keyDerivationDigest = generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            info.getCipherAlgorithm(),
            info.getKeyLength(),
        )
        val cardsChoice = generator.getHash(keyDerivationDigest, listOf(challenge.toByteArray(Charsets.UTF_8)))
        assertTrue(
            "the signing digest must not be the one the card's PACE cipher implies",
            !cardsChoice.contentEquals(pso.plain.data),
        )
    }

    /**
     * THE CALLER CHOOSES THE SIGNING DIGEST, AND THE CARD SEES THE CHOICE.
     *
     * The counterpart of the assertion above: `digest` is not decoration on the
     * signature, it decides the octets PERFORM SECURITY OPERATION carries.
     * SHA-384 and SHA-512 produce different lengths as well as different values,
     * so a parameter that were quietly ignored could not pass this.
     */
    @Test
    fun theCallerChoosesWhatTheCardSigns() = runBlocking {
        val generator = SecureMessagingSessionKeyGenerator()
        for (digest in SigningDigest.entries) {
            val card = card()
            EIDReader(profile, DirectCardConnection(card)).signChallenge(
                challenge = challenge,
                pin = personalIdentificationNumber,
                can = null,
                keyType = CardKeyType.rsa,
                digest = digest,
            )
            val expected = generator.getHash(digest.specName, listOf(challenge.toByteArray(Charsets.UTF_8)))
            val pso = checkNotNull(card.exchanges.lastOrNull())
            assertArrayEquals("$digest did not reach the card", expected, pso.plain.data)
        }
    }

    /**
     * AND SHA-1 CANNOT BE ASKED FOR AT ALL.
     *
     * The floor is the TYPE and not a runtime rejection, so this is what there
     * is to assert: no entry of [SigningDigest] names it, every entry resolves to
     * a real digest, and the entry NAMES match the twin's cases exactly.
     */
    @Test
    fun theSigningDigestHasNoSHA1Entry() {
        assertEquals(listOf("sha256", "sha384", "sha512"), SigningDigest.entries.map { it.name })
        assertEquals(SigningDigest.sha256, SigningDigest.default)
        for (digest in SigningDigest.entries) {
            assertEquals(digest.hashAlgorithm, hashAlgorithm(digest.specName))
            assertTrue(digest.hashAlgorithm != HashAlgorithm.sha1)
        }
    }

    /**
     * WITHOUT A CARD ACCESS NUMBER THE OPTIONAL STEP IS SKIPPED, AND THE REST
     * STILL RUNS.
     *
     * A credential the caller did not supply is not an error — a profile may
     * offer an optional step. What makes skipping SAFE is that the credential is
     * not marked established, so anything requiring it is still refused.
     */
    @Test
    fun anUnsuppliedCredentialSkipsItsStepAndTheRestStillRuns() = runBlocking {
        val card = card()
        val reader = EIDReader(profile, DirectCardConnection(card))

        val signed = reader.signChallenge(
            challenge = challenge,
            pin = personalIdentificationNumber,
            can = null,
            keyType = CardKeyType.rsa,
        )

        assertEquals("one PACE ceremony, not two", 1, card.completedPACERuns)
        assertEquals(
            "and it was the PIN's",
            listOf(profile.credential(ContextKey.pin).keyReference),
            card.announcedCredentials.toList(),
        )
        assertArrayEquals(holderCertificate, signed.certificate)
    }

    /**
     * **THE CREDENTIAL GATE, END TO END.**
     *
     * `establishSession` runs and skips BOTH PACE steps, because the caller
     * supplied neither password. The signing operation requires the PIN, so it
     * is refused — and the card sees the session's own traffic and NOT ONE
     * command of the operation's. That is the difference between "gated" and
     * "fails eventually".
     */
    @Test
    fun anOperationWhoseCredentialWasNeverEstablishedSendsNoneOfItsCommands() {
        val card = card()
        val reader = EIDReader(profile, DirectCardConnection(card))

        try {
            runBlocking {
                reader.run(StandardOperation.signChallenge, OperationContext(CardKeyType.rsa))
            }
            throw AssertionError("the signing operation ran without its credential")
        } catch (expected: ProfileError.RequiredCapabilityMissing) {
            assertTrue(expected.message.orEmpty().contains(StandardOperation.signChallenge))
        }

        assertEquals("no ceremony completed", 0, card.completedPACERuns)
        assertTrue("no command was ever protected", card.exchanges.none { it.wasProtected })
        // establishSession's own read happened; the signing operation's did not.
        // The signing operation's first act is a SELECT of the holder's file, and
        // that identifier never reached the card.
        val selected = card.exchanges.mapNotNull { it.plain.data }.map { SimulatedCard.hexOf(it) }
        assertTrue(
            "not one command of the guarded operation was sent",
            SimulatedCard.hexOf(profile.file("holderCert").identifier) !in selected,
        )
    }

    /**
     * A CREDENTIAL OF THE WRONG LENGTH IS REFUSED BEFORE IT REACHES THE CARD.
     *
     * The profile declares how long each credential is. A password that does not
     * match is a caller mistake, and spending a card's retry counter on it would
     * be the library's.
     */
    @Test
    fun aCredentialOfTheWrongLengthIsRefusedBeforeThePACEStep() {
        val card = card()
        val reader = EIDReader(profile, DirectCardConnection(card))
        try {
            runBlocking {
                reader.signChallenge(
                    challenge = challenge,
                    pin = personalIdentificationNumber.dropLast(1),
                    can = null,
                    keyType = CardKeyType.rsa,
                )
            }
            throw AssertionError("a short PIN was accepted")
        } catch (expected: ProfileError.InvalidValue) {
            assertTrue(expected.message.orEmpty().contains(ContextKey.pin))
        }
        assertEquals("no ceremony was begun", 0, card.completedPACERuns)
        assertTrue("and nothing authenticated the card", card.announcedCredentials.isEmpty())
    }

    /**
     * `readCertificateChain` IS THE SAME CEREMONY WITH A DIFFERENT SECOND HALF,
     * and it comes back with the chain split as the profile wrote it.
     */
    @Test
    fun readCertificateChainRunsTheSameCeremony() = runBlocking {
        val card = card()
        val connection = DirectCardConnection(card)
        val chain = EIDReader(profile, connection).readCertificateChain(
            pin = personalIdentificationNumber,
            can = cardAccessNumber,
        )

        assertArrayEquals(holderCertificate, chain.certificate)
        assertEquals(listOf(issuerCertificateOne.size, issuerCertificateTwo.size), chain.chain.map { it.size })
        assertArrayEquals(issuerCertificateOne, chain.chain[0])
        assertArrayEquals(issuerCertificateTwo, chain.chain[1])
        assertEquals(
            listOf(
                CardSessionStatus.EstablishingSecureChannel,
                CardSessionStatus.Running(StandardOperation.readCertificateChain),
            ),
            connection.statuses,
        )
    }

    /**
     * A HOST ASKING FOR AN OPERATION THE PROFILE DOES NOT DEFINE IS TOLD SO
     * BEFORE A CARD IS TOUCHED.
     *
     * `EIDReader` looks up `establishSession` AND the named operation before it
     * takes the connection, so a misconfigured profile fails at the call rather
     * than with a card held against the phone.
     */
    @Test
    fun anUndefinedOperationFailsBeforeTheConnectionIsTaken() {
        val card = card()
        val reader = EIDReader(profile, DirectCardConnection(card))
        try {
            runBlocking { reader.run("noSuchOperation", OperationContext(CardKeyType.rsa)) }
            throw AssertionError("an undefined operation was run")
        } catch (expected: ProfileError.UndefinedOperation) {
            assertEquals("noSuchOperation", expected.name)
        }
        assertTrue("the card was never reached", card.exchanges.isEmpty())
    }

    /**
     * A PROFILE WITH NO `establishSession` IS REFUSED THE SAME WAY, and this is
     * the case an empty profile falls into.
     *
     * It used to name `CardProfileLoader.template()`, because the shipped
     * template WAS this profile. The template is now a complete worked example,
     * so the subject moved to [Fixtures.EMPTY_TEMPLATE], which is the same nine
     * empty sections the shipped file used to hold. NOTHING ASSERTED HERE
     * CHANGED — same expected error, same "the card was never reached".
     */
    @Test
    fun aProfileWithoutEstablishSessionIsRefusedBeforeTheConnectionIsTaken() {
        val card = card()
        val reader = EIDReader(Fixtures.profile(Fixtures.EMPTY_TEMPLATE), DirectCardConnection(card))
        try {
            runBlocking { reader.run(StandardOperation.signChallenge, OperationContext(CardKeyType.rsa)) }
            throw AssertionError("an empty profile reached a card")
        } catch (expected: ProfileError.UndefinedOperation) {
            assertEquals(StandardOperation.establishSession, expected.name)
        }
        assertTrue("the card was never reached", card.exchanges.isEmpty())
    }

    /**
     * A PACE STEP BEFORE `parseCardAccess` IS A TYPED FAILURE, NOT A CRASH.
     *
     * The profile decides the order of its own steps and may get it wrong. What
     * the library owes is a named cause.
     */
    @Test
    fun aPACEStepWithNoParsedCardAccessIsATypedFailure() {
        val reordered = Fixtures.profile(
            Fixtures.mutating(
                Fixtures.CEREMONY_CARD,
                """{ "op": "native", "native": "parseCardAccess" },""",
                "",
            ),
        )
        val reader = EIDReader(reordered, DirectCardConnection(card()))
        val context = OperationContext(
            CardKeyType.rsa,
            mapOf(ContextKey.pin to RuntimeValue.Text(personalIdentificationNumber)),
        )
        try {
            runBlocking { reader.run(StandardOperation.establishSession, context) }
            throw AssertionError("PACE ran with no parsed EF.CardAccess")
        } catch (expected: CardError.PACENotSupported) {
            assertTrue(expected.message.orEmpty().isNotEmpty())
        }
    }

    // ── The caller's own object, before and after ────────────────────────

    /**
     * **THE CONTEXT A HOST HANDS IN IS NEVER WRITTEN INTO, AND THE RESULTS COME
     * BACK AS A RETURN VALUE.**
     *
     * ## THE DEFECT THIS PINS
     *
     * `run` used to take the host's own [OperationContext] and let the
     * interpreter `record` into it. `OperationContext` is a CLASS here, so the
     * host kept a reference to the very object being written; a host reading it
     * from another thread while `run` was suspended was a genuine data race, and
     * no Kotlin annotation exists that says so. The KDoc asked hosts not to. This
     * asserts that the request is no longer needed: the interpreter works on a
     * snapshot and the host's object is not a party to the operation at all.
     *
     * ## THE THREE HALVES OF IT, AND WHY THE LAST TWO ARE NOT DECORATION
     *
     *  1. the caller's object holds exactly the keys, values and stamps it was
     *     seeded with, and an empty ledger;
     *  2. the RETURNED object holds the operation's results;
     *  3. the returned object carries the PROVENANCE MAP and the
     *     `keptCardAnswers` LEDGER, so `signatureThisLibraryCanVouchFor` — which
     *     reads both, and whose refusal took five audit rounds to build — still
     *     has everything it reads. A copy that dropped either would leave every
     *     other test in this repository passing and the guarantee disarmed.
     */
    @Test
    fun theCallersOwnContextIsNeverWrittenIntoAndTheResultsComeBackFromRun() = runBlocking {
        val reader = EIDReader(profile, DirectCardConnection(card()))
        val callers = OperationContext(
            CardKeyType.rsa,
            mapOf(
                ContextKey.pin to RuntimeValue.Text(personalIdentificationNumber),
                ContextKey.can to RuntimeValue.Text(cardAccessNumber),
                ContextKey.challenge to RuntimeValue.Text(challenge),
            ),
        )
        val seededKeys = callers.values.keys.sorted()
        val seededOrigins = seededKeys.associateWith { callers.provenanceOf(it) }

        val ran = reader.run(StandardOperation.signChallenge, callers)

        // ── 1. THE CALLER'S OBJECT, WHICH THE OPERATION NEVER TOUCHED ─────
        //
        // AGAINST THE PREVIOUS REVISION THIS ASSERTION READ:
        //   expected:<[can, challenge, pin]>
        //   but was:<[can, cardAccess, certificate, certificateChain, challenge,
        //             hashedChallenge, pin, signedChallenge]>
        // Five card-derived values in the host's own object, written while `run`
        // was suspended. That is the race, and this is it not happening.
        assertEquals(
            "the caller's own object holds exactly the keys it seeded",
            seededKeys,
            callers.values.keys.sorted(),
        )
        assertEquals(
            "and every stamp on it is still the caller's own",
            seededOrigins,
            seededKeys.associateWith { callers.provenanceOf(it) },
        )
        assertEquals(
            "and nothing was appended to its ledger",
            emptyList<ValueProvenance>(),
            callers.keptCardAnswers,
        )
        assertNotSame("the returned context is not the one that went in", callers, ran)

        // ── 2. THE RETURNED ONE, WHICH CARRIES THE WHOLE OPERATION ────────
        assertEquals(
            "everything the ceremony produced came back",
            listOf(
                ContextKey.can,
                ContextKey.cardAccess,
                ContextKey.certificate,
                ContextKey.certificateChain,
                ContextKey.challenge,
                ContextKey.hashedChallenge,
                ContextKey.pin,
                ContextKey.signedChallenge,
            ),
            ran.values.keys.sorted(),
        )
        assertEquals("the caller's own choice of key type came with it", CardKeyType.rsa, ran.keyType)
        assertEquals("and the digest it chose", SigningDigest.sha256, ran.signingDigest)

        // ── 3. THE PROVENANCE MAP AND THE LEDGER, WHICH ARE THE POINT ─────
        //
        // A copy that carried the VALUES and dropped these would leave every
        // other test in this repository green and disarm both runtime refusals:
        // the stamp is what `unprovenReturnValue` compares, and the ledger is
        // what the exactly-one-kept-answer clause counts.
        val signedByTheCard = ValueProvenance.CardResponse(
            to = ValueProvenance.LibrarysDigest(
                of = ValueProvenance.CallerSupplied(ContextKey.challenge),
                using = SigningDigest.sha256,
            ),
            sentBy = ProfileStepKind.pso,
        )
        assertEquals(
            "the signature's stamp survived the copy",
            signedByTheCard,
            ran.provenanceOf(ContextKey.signedChallenge),
        )
        assertEquals(
            "the certificate is still card file contents and not something a step computed",
            ValueProvenance.CardFileContents,
            ran.provenanceOf(ContextKey.certificate),
        )
        assertEquals(
            "the caller's own seed is still stamped as the caller's, which is what binds the digest",
            ValueProvenance.CallerSupplied(ContextKey.challenge),
            ran.provenanceOf(ContextKey.challenge),
        )
        assertEquals("the ledger came across whole", listOf(signedByTheCard), ran.keptCardAnswers)

        // ── 4. AND THE GUARANTEE ITSELF, READ OFF THE RETURNED OBJECT ─────
        //
        // The same call `signChallenge` makes, made here against `run`'s return
        // value: if the copy had lost either half, this throws.
        assertArrayEquals(
            "the signature this library can vouch for is vouchable off the returned context",
            ran[ContextKey.signedChallenge]?.bytesValue,
            ran.signatureThisLibraryCanVouchFor(SigningDigest.sha256),
        )
    }

    /**
     * TURNING RECORDING ON CHANGES NOTHING ABOUT THE CEREMONY.
     *
     * The recorder is a decorator like any other and a recorder that altered the
     * exchange would be worse than none. That the transcript holds the LOGICAL
     * command rather than the wire one — the property that makes it worth
     * reading, and on a real card exactly why one must never be committed here —
     * is asserted at the chain level in `TransportWrapperTest`, where the
     * assembled order is what is under test.
     *
     * DRIVEN THROUGH `CardSession` AND NOT `EIDReader`, BECAUSE THE READER NO
     * LONGER OFFERS THE SWITCH. `recordTranscripts` exposed no transcript and
     * captured the credentials on the way past, so it was removed; a host that
     * wants a transcript assembles the chain, exactly as this test now does.
     */
    @Test
    fun recordingChangesNothingAboutTheCeremony() = runBlocking {
        suspend fun run(recording: Boolean): SimulatedCard {
            val card = card()
            val session = CardSession(profile, CardTransportChain(card, recording = recording, logging = false))
            val interpreter = StepInterpreter(session)
            StandardNativeOperations.register(interpreter)
            val context = OperationContext(
                CardKeyType.rsa,
                mapOf(
                    ContextKey.pin to RuntimeValue.Text(personalIdentificationNumber),
                    ContextKey.challenge to RuntimeValue.Text(challenge),
                ),
            )
            interpreter.run(StandardOperation.establishSession, context)
            interpreter.run(StandardOperation.signChallenge, context)
            return card
        }

        val recorded = run(recording = true)
        val plain = run(recording = false)
        assertEquals(1, recorded.completedPACERuns)
        assertEquals(
            "the same commands reached the card either way",
            plain.exchanges.map { it.plain.ins to it.wasProtected },
            recorded.exchanges.map { it.plain.ins to it.wasProtected },
        )
    }

    private companion object {
        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SEQUENCE tag. */
        const val SEQUENCE_TAG: Byte = 0x30

        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SET tag. */
        const val SET_TAG: Byte = 0x31

        /**
         * spec-cite BSI TR-03110 part 3 §A.1.1 — the version of a PACE security
         * info. A protocol version number, not a card value.
         */
        const val SECURITY_INFO_VERSION = 2
    }
}
