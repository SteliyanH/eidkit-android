/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.toAsn1Length
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.NativeOperation
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.ProfileOperation
import io.github.steliyanh.eidkit.profile.ProfileStep
import io.github.steliyanh.eidkit.profile.ProfileStepKind
import io.github.steliyanh.eidkit.profile.StatusWordMapping
import io.github.steliyanh.eidkit.profile.StatusWordPattern
import io.github.steliyanh.eidkit.profile.StatusWordTable
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.protocols.SecurityInfo
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.session.ChunkedReadPolicy
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE CARD SESSION'S OWN COMMANDS, AND THE THREE BEHAVIOURS THAT WERE REAL
 * DEFECTS.
 *
 * Each of the three has a test that FAILS against the wrong behaviour rather
 * than one that merely exercises the right one, because a test that passes under
 * both is not evidence:
 *
 *  1. **The credential gate.** An operation whose requirement was never
 *     established must reach the card ZERO times.
 *     [anUnestablishedCredentialReachesTheCardZeroTimes] counts exchanges, so a
 *     gate that failed LATE — after one select, say — fails the assertion where
 *     a plain "it throws" would have passed.
 *  2. **Status-word precedence.** Step-local outranks the profile, which
 *     outranks ISO. [aStepOverrideDoesNotLetISOOutrankTheProfilesOwnTable] uses
 *     a profile that maps an ISO-KNOWN pattern to a meaning of its own and a
 *     step that overrides a DIFFERENT one. Under the twin's defect — a step
 *     table built with the ISO defaults merged in — the ISO meaning answers and
 *     the assertion fails.
 *  3. **Chunk degradation.** [degradingTheReadPolicyChangesWhatIsAskedFor] reads
 *     the expected length off the commands that actually reached the transport,
 *     so a `degrade()` that changed a field nobody sent would fail it.
 *
 * **NO STATUS WORD AND NO IDENTIFIER IS WRITTEN IN THIS FILE.** Every one is
 * derived at run time — from the pattern under test, from the ISO table, or by
 * searching for a word no table claims. That is why the file carries no byte
 * runs, and it also means a test cannot drift away from the entry it is about.
 */
class CardSessionTest {

    // ── Building status words without writing one ─────────────────────────

    /** The status word a pattern matches, with each wildcard nibble filled in. */
    private fun statusWordFor(pattern: String, wildcard: Char = '1'): StatusWord =
        StatusWord(pattern.replace('?', wildcard).toInt(radix = 16))

    /** The first ISO default whose mapping is [error]. */
    private fun isoPatternFor(error: StatusWordMapping.KnownError): String =
        StatusWordTable.isoDefaults.first { (it.second as? StatusWordMapping.Known)?.error == error }.first

    /**
     * A status word NO table claims, found by asking the table rather than by
     * writing one down. Self-verifying: if a later profile or ISO entry covered
     * it, the search would simply move on to the next.
     */
    private fun unmappedStatusWord(table: StatusWordTable): StatusWord = (1..0xFFFF).asSequence()
        .map { StatusWord(it) }
        .first { !it.isSuccess && table.error(it) is CardError.UnexpectedStatusWord }

    /** The pattern the fictional profile gives a meaning of its own. */
    private val profileDefinedPattern: String =
        checkNotNull(
            Fixtures.EXAMPLE_CARD.lineSequence()
                .map { it.trim() }
                .firstOrNull { it.contains("\"error\": \"custom\"") }
                ?.substringAfter('"')
                ?.substringBefore('"'),
        ) { "the fixture no longer carries a profile-defined status word" }

    // ── Fixtures ──────────────────────────────────────────────────────────

    private val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)

    private fun sessionOver(vararg answers: ResponseAPDU): Pair<CardSession, ScriptedCardTransport> {
        val transport = ScriptedCardTransport(answers.map { ScriptedCardTransport.Exchange(it) })
        return Pair(CardSession(profile, transport), transport)
    }

    /**
     * The same profile, with one operation of one step, so a step can be driven.
     *
     * THROUGH `CardProfile.of`, WHICH IS `internal`, because the constructor is
     * now `private`: a consumer cannot assemble a profile by hand and walk past
     * the loader's refusals (`ProfileVisibilityTest`). This suite lives in the
     * same module, so it may — and it is the only thing in the repository that
     * does, deliberately: it is building a one-step profile in order to drive one
     * step, not to evade a check.
     */
    private fun profileRunning(step: ProfileStep, base: CardProfile = profile): CardProfile = CardProfile.of(
        schemaVersion = base.schemaVersion,
        profileVersion = base.profileVersion,
        cardIdentifier = base.cardIdentifier,
        cardName = base.cardName,
        files = base.files,
        fileGroups = base.fileGroups,
        credentials = base.credentials,
        keys = base.keys,
        statusWords = base.statusWords,
        operations = mapOf(STEP_UNDER_TEST to ProfileOperation(STEP_UNDER_TEST, emptyList(), listOf(step))),
    )

    /**
     * A BER structure whose header declares [payload]'s length.
     *
     * spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SEQUENCE tag, and §8.1.3
     * for the length field that follows it. It identifies no card; it is the
     * shape every BER structure has, and discovering that length is the whole
     * reason a chunked read reads a header first.
     */
    private fun berStructure(payload: ByteArray): ByteArray =
        byteArrayOf(SEQUENCE_TAG) + toAsn1Length(payload.size) + payload

    // ── 1. The chunked read ───────────────────────────────────────────────

    /**
     * The whole structure arrives, in as many chunks as the card felt like
     * sending, and each offset advances by exactly what was received.
     *
     * THE CARD UNDERSHOOTS. Every chunk but the last returns fewer octets than
     * were asked for, which is legal and is what a card with a small transceive
     * buffer does. A loop that assumed the requested length arrived would read
     * the next chunk from the wrong offset and reassemble a corrupt file.
     */
    @Test
    fun aChunkedReadReassemblesUndershootingChunks() = runBlocking {
        val payload = filler(300)
        val structure = berStructure(payload)
        val bodyStart = structure.size - payload.size
        val remainder = structure.copyOfRange(bodyStart, structure.size)
        val (session, transport) = sessionOver(
            success(structure.copyOfRange(0, HEADER_OCTETS)),
            success(remainder.copyOfRange(0, 100)),
            success(remainder.copyOfRange(100, 200)),
            success(remainder.copyOfRange(200, remainder.size)),
        )

        assertArrayEquals("the structure is reassembled octet for octet", structure, session.readBinary())
        assertTrue("the script is used up", transport.isScriptExhausted)

        // P1 and P2 are the offset, most significant octet first, and it is the
        // count of octets ALREADY HELD rather than the count of exchanges.
        val offsets = transport.sent.drop(1).map { ((it.p1.toInt() and 0xFF) shl 8) or (it.p2.toInt() and 0xFF) }
        assertEquals(listOf(bodyStart, bodyStart + 100, bodyStart + 200), offsets)
    }

    /**
     * A CHUNK OF NO OCTETS WHILE OCTETS ARE STILL CLAIMED IS A CARD THAT WILL
     * NEVER FINISH, and it is refused rather than looped on.
     */
    @Test
    fun aZeroLengthChunkWithBytesStillClaimedIsRefused() {
        val structure = berStructure(filler(64))
        val (session, _) = sessionOver(
            success(structure.copyOfRange(0, HEADER_OCTETS)),
            success(ByteArray(0)),
        )
        val failure = failingWithCardError { session.readBinary() }
        assertTrue(failure is CardError.MalformedResponse)
        assertTrue("the failure says how much was outstanding", failure.message.orEmpty().contains("remaining"))
    }

    /**
     * A HEADER SHORTER THAN FOUR OCTETS IS A TYPED FAILURE, NOT A TRAP.
     *
     * The source this replaces sliced the first four octets unconditionally and
     * crashed on a card that returned three. Those octets come off a card, so
     * the crash was remotely triggerable.
     */
    @Test
    fun aHeaderShorterThanFourBytesIsRefused() {
        for (size in 0 until HEADER_OCTETS) {
            val (session, _) = sessionOver(success(filler(size)))
            val failure = failingWithCardError { session.readBinary() }
            assertTrue("a $size-octet header must be refused", failure is CardError.MalformedResponse)
            assertTrue(failure.message.orEmpty().contains("shorter than four"))
        }
    }

    /**
     * **THE DEGRADED READ IS PROVEN TO DEGRADE, ON THE WIRE.**
     *
     * The predecessors diverged here: iOS backed off when a card
     * complained about the first chunk size and Android had no fallback at all,
     * so Android failed where iOS recovered. **Exposing a `degrade()` is not the
     * fix — CHANGING WHAT IS ASKED FOR is**, so this reads the expected length
     * off the commands the transport actually received rather than off the
     * policy object.
     */
    @Test
    fun degradingTheReadPolicyChangesWhatIsAskedFor() = runBlocking {
        val policy = ChunkedReadPolicy()
        val structure = berStructure(filler(policy.chunkSize * 3))
        val bodyStart = structure.size - policy.chunkSize * 3
        val answers = mutableListOf(success(structure.copyOfRange(0, HEADER_OCTETS)))
        var offset = bodyStart
        while (offset < structure.size) {
            val end = minOf(offset + policy.degradedChunkSize, structure.size)
            answers.add(success(structure.copyOfRange(offset, end)))
            offset = end
        }
        val (session, transport) = sessionOver(*answers.toTypedArray())

        assertTrue("there is a rung to step down to", session.reduceReadChunkSize())
        assertArrayEquals(structure, session.readBinary())

        val asked = transport.sent.drop(1).map { it.le }
        assertTrue("something was asked for", asked.isNotEmpty())
        assertTrue("nothing asks for the undegraded size: $asked", asked.none { it == policy.chunkSize })
        assertEquals("the first full chunk asks for the degraded size", policy.degradedChunkSize, asked.first())

        // And there is nowhere further to go, which is what stops a caller
        // backing off forever against a link that will never carry the file.
        assertTrue("the bottom rung is the last one", !session.reduceReadChunkSize())
    }

    /** An overriding host gets exactly the size it asked for, on the wire. */
    @Test
    fun anOverriddenChunkSizeReachesTheWire() = runBlocking {
        val chunk = 16
        val structure = berStructure(filler(chunk))
        val bodyStart = structure.size - chunk
        val (session, transport) = sessionOver(
            success(structure.copyOfRange(0, HEADER_OCTETS)),
            success(structure.copyOfRange(bodyStart, structure.size)),
        )
        session.overrideReadChunkSize(chunk)
        session.readBinary()
        assertEquals(chunk, transport.sent[1].le)
    }

    /**
     * WATCHED TO FAIL BEFORE THE FIX. A file that is one BER object, as a
     * certificate is, is cut at the length the object declares, so an object
     * whose last octet is zero keeps it. Trimming every trailing zero took it
     * off, and a certificate whose signature ended in one stopped parsing.
     */
    @Test
    fun aWholeFileReadKeepsAnObjectThatEndsInAZeroOctet() = runBlocking {
        val structure = berStructure(filler(40) + ByteArray(1))
        val (session, _) = sessionOver(success(structure + ByteArray(16)))
        assertArrayEquals(structure, session.readBinaryWholeFile())
    }

    /** Something other than padding after the object: nothing is cut at its length. */
    @Test
    fun aWholeFileReadOfAnObjectWithMoreAfterItOnlyLosesTheZeroes() = runBlocking {
        val structure = berStructure(filler(40))
        val trailer = filler(3)
        val (session, _) = sessionOver(success(structure + trailer + ByteArray(16)))
        assertArrayEquals(structure + trailer, session.readBinaryWholeFile())
    }

    /** A one-octet file is that octet, not an empty object whose length is padding. */
    @Test
    fun aWholeFileReadOfOneOctetIsThatOctet() = runBlocking {
        val octet = filler(1)
        val (session, _) = sessionOver(success(octet + ByteArray(16)))
        assertArrayEquals(octet, session.readBinaryWholeFile())
    }

    /** An answer of nothing but padding is an empty file, not an object of tag zero. */
    @Test
    fun aWholeFileReadOfOnlyPaddingIsEmpty() = runBlocking {
        val (session, _) = sessionOver(success(ByteArray(16)))
        assertEquals(0, session.readBinaryWholeFile().size)
    }

    /** A whole-file read is ONE extended-length command, and the padding comes off. */
    @Test
    fun aWholeFileReadTrimsTheCardsPadding() = runBlocking {
        val file = filler(48)
        val (session, transport) = sessionOver(success(file + ByteArray(16)))
        assertArrayEquals(file, session.readBinaryWholeFile())
        assertEquals("one command, not a chain", 1, transport.sent.size)
        assertTrue("it asks for more than a short response can carry", (transport.sent[0].le ?: 0) > SHORT_LE_CEILING)
    }

    // ── 2. Status words, and their precedence ─────────────────────────────

    /** The normal-processing word passes straight through, body and all. */
    @Test
    fun aSuccessfulStatusWordReturnsTheResponse() = runBlocking {
        val body = filler(8)
        val (session, _) = sessionOver(success(body))
        assertArrayEquals(body, session.transmit(anyCommand()).data)
    }

    /**
     * AN UNMAPPED STATUS WORD SURFACES AS ITSELF. Never as a sentence, never as
     * "unknown", and never as something a caller has to read a message to
     * identify. That is what makes string comparison as control flow
     * unnecessary, which is the defect this whole table exists to delete.
     */
    @Test
    fun anUnmappedStatusWordSurfacesAsItself() {
        val unmapped = unmappedStatusWord(profile.statusWords)
        val (session, _) = sessionOver(ResponseAPDU(ByteArray(0), unmapped))
        val failure = failingWithCardError { session.transmit(anyCommand()) }
        assertTrue(failure is CardError.UnexpectedStatusWord)
        assertEquals(unmapped, (failure as CardError.UnexpectedStatusWord).statusWord)
    }

    /** `expectSw` accepts a word the profile would otherwise have raised on. */
    @Test
    fun expectSwAcceptsAWordTheProfileWouldHaveRaisedOn() {
        val statusWord = statusWordFor(profileDefinedPattern)
        val body = filler(4)

        val (refusing, _) = sessionOver(ResponseAPDU(body, statusWord))
        assertTrue(
            "without expectSw the profile's own meaning is raised",
            failingWithCardError { refusing.transmit(anyCommand()) } is CardError.ProfileDefined,
        )

        val (accepting, _) = sessionOver(ResponseAPDU(body, statusWord))
        val response = runBlocking {
            accepting.transmit(anyCommand(), accepting = listOf(pattern(profileDefinedPattern)))
        }
        assertEquals("the word reaches the caller unchanged", statusWord, response.statusWord)
        assertArrayEquals("and so does the body", body, response.data)
    }

    /** A step-local override outranks the profile's own entry for the same word. */
    @Test
    fun aStepOverrideOutranksTheProfilesEntry() {
        val (session, _) = sessionOver(ResponseAPDU(ByteArray(0), statusWordFor(profileDefinedPattern)))
        val failure = failingWithCardError {
            session.transmit(
                anyCommand(),
                overrides = listOf(
                    pattern(profileDefinedPattern) to
                        StatusWordMapping.Known(StatusWordMapping.KnownError.fileNotFound),
                ),
            )
        }
        assertTrue("the step's meaning wins, not the profile's", failure is CardError.FileNotFound)
    }

    /**
     * **THE PRECEDENCE TEST, AND THE ONE THAT FAILS AGAINST THE TWIN'S DEFECT.**
     *
     * The profile maps a pattern the ISO table ALSO carries, to a meaning of its
     * own. A step then overrides a DIFFERENT, unrelated pattern. The card answers
     * the first one.
     *
     * Correct: the step-local table does not match, so the PROFILE'S entry
     * answers — `ProfileDefined`.
     *
     * The twin's defect: the step-local table was built with the initialiser
     * that merges the ISO defaults in, so it DOES match — out of the generic ISO
     * meaning — and is thrown before the profile's table is ever consulted. This
     * assertion sees `WrongPin` instead, and fails.
     */
    @Test
    fun aStepOverrideDoesNotLetISOOutrankTheProfilesOwnTable() {
        val shared = isoPatternFor(StatusWordMapping.KnownError.wrongPin)
        val overriding = Fixtures.profile(
            Fixtures.mutating(
                Fixtures.EXAMPLE_CARD,
                """"$shared": { "error": "wrongPin" }""",
                """"$shared": { "error": "custom", "name": "$PROFILE_MEANING" }""",
            ),
        )
        val transport = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange(ResponseAPDU(ByteArray(0), statusWordFor(shared)))),
        )
        val session = CardSession(overriding, transport)

        val failure = failingWithCardError {
            session.transmit(
                anyCommand(),
                overrides = listOf(
                    pattern(profileDefinedPattern) to
                        StatusWordMapping.Known(StatusWordMapping.KnownError.fileNotFound),
                ),
            )
        }
        assertTrue(
            "the profile's meaning must answer, not the ISO default the step table would have merged in",
            failure is CardError.ProfileDefined,
        )
        assertEquals(PROFILE_MEANING, (failure as CardError.ProfileDefined).name)
    }

    /** With neither a step entry nor a profile entry, the generic ISO meaning answers. */
    @Test
    fun theISODefaultAnswersWhenNeitherTheStepNorTheProfileDoes() {
        val isoOnly = isoPatternFor(StatusWordMapping.KnownError.fileNotFound)
        val (session, _) = sessionOver(ResponseAPDU(ByteArray(0), statusWordFor(isoOnly)))
        val failure = failingWithCardError {
            session.transmit(
                anyCommand(),
                overrides = listOf(
                    pattern(profileDefinedPattern) to
                        StatusWordMapping.Known(StatusWordMapping.KnownError.verificationFailed),
                ),
            )
        }
        assertTrue(failure is CardError.FileNotFound)
    }

    /**
     * THE TWO STEP-LOCAL FIELDS REACH THE WIRE THROUGH THE INTERPRETER, NOT ONLY
     * THROUGH A DIRECT CALL.
     *
     * A `transmit` that honoured `expectSw` and `onSw` while the interpreter
     * dropped them on the way would pass every assertion above and still fail on
     * a card, so both are driven through a real `ProfileStep`.
     */
    @Test
    fun expectSwAndOnSwReachTheWireThroughTheInterpreter() = runBlocking {
        val statusWord = statusWordFor(profileDefinedPattern)

        val accepting = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange(ResponseAPDU(ByteArray(0), statusWord))),
        )
        val acceptingStep = ProfileStep(
            ProfileStepKind.select,
            file = SELECTABLE_FILE,
            expectSw = listOf(pattern(profileDefinedPattern)),
        )
        StepInterpreter(CardSession(profileRunning(acceptingStep), accepting))
            .run(STEP_UNDER_TEST, OperationContext(CardKeyType.rsa))
        assertEquals("the command went out and the step accepted the answer", 1, accepting.sent.size)

        val refusing = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange(ResponseAPDU(ByteArray(0), statusWord))),
        )
        val refusingStep = ProfileStep(
            ProfileStepKind.select,
            file = SELECTABLE_FILE,
            onSw = listOf(
                pattern(profileDefinedPattern) to
                    StatusWordMapping.Known(StatusWordMapping.KnownError.authenticationMethodBlocked),
            ),
        )
        val failure = failingWithCardError {
            StepInterpreter(CardSession(profileRunning(refusingStep), refusing))
                .run(STEP_UNDER_TEST, OperationContext(CardKeyType.rsa))
        }
        assertTrue("the step's own meaning reached the mapping", failure is CardError.AuthenticationMethodBlocked)
    }

    // ── 3. The credential gate ────────────────────────────────────────────

    /**
     * **AN OPERATION WHOSE CREDENTIAL WAS NEVER ESTABLISHED REACHES THE CARD
     * ZERO TIMES.**
     *
     * Not "it fails", and not "it fails at the step that needs it": a half-run
     * ceremony leaves the card in a state neither side agreed on. The transport
     * counts exchanges, so a gate that ran late — after the first select, say —
     * fails this assertion where a plain "it throws" would have passed.
     */
    @Test
    fun anUnestablishedCredentialReachesTheCardZeroTimes() {
        val transport = ConstantCardTransport({ success() })
        val session = CardSession(profile, transport)
        val interpreter = StepInterpreter(session)

        val failure = try {
            runBlocking { interpreter.run(StandardOperation.signChallenge, OperationContext(CardKeyType.rsa)) }
            throw AssertionError("an operation ran without the credential it requires")
        } catch (expected: ProfileError.RequiredCapabilityMissing) {
            expected
        }

        assertEquals("THE CARD WAS NOT TOUCHED", 0, transport.exchangeCount)
        assertTrue("the failure names the operation", failure.message.orEmpty().contains("signChallenge"))
        assertTrue("and the requirement", failure.message.orEmpty().contains("pace:"))
        assertTrue("nothing was established", session.establishedCredentials.isEmpty())
    }

    /** Establishing the credential lets the same operation past the gate. */
    @Test
    fun anEstablishedCredentialOpensTheGate() = runBlocking {
        val guarded = Fixtures.profile(Fixtures.REQUIRING_NATIVE)
        val transport = ConstantCardTransport({ success() })
        val session = CardSession(guarded, transport)
        val interpreter = StepInterpreter(session)
        var ran = false
        interpreter.register("parseCardAccess", NativeOperation { _, _, _ -> ran = true })

        session.markCredentialEstablished("userPin")
        interpreter.run("guarded", OperationContext(CardKeyType.rsa))
        assertTrue("the operation ran once the credential was established", ran)
        assertEquals(listOf("userPin"), session.establishedCredentials)
    }

    /** The established list is a snapshot, like everything else handed out here. */
    @Test
    fun theEstablishedCredentialListIsASnapshot() {
        val session = CardSession(profile, ConstantCardTransport({ success() }))
        val before = session.establishedCredentials
        session.markCredentialEstablished("userPin")
        assertTrue("the earlier list did not change underneath its reader", before.isEmpty())
        assertEquals(listOf("userPin"), session.establishedCredentials)
    }

    // ── MSE:Set AT and the password's retry counter ───────────────────────

    /**
     * The status word a card answers MSE:Set AT with when [attemptsLeft]
     * attempts remain: the ISO retry-counter pattern with the counter filled
     * in, found through the table rather than written down.
     */
    private fun retryCounter(attemptsLeft: Int): StatusWord = statusWordFor(
        isoPatternFor(StatusWordMapping.KnownError.wrongPin),
        wildcard = "%X".format(attemptsLeft).single(),
    )

    private fun announcePACE(session: CardSession) = runBlocking {
        // Any of the fictional profile's invented references: the scripted card
        // answers by script, so which one is announced does not matter.
        session.setAuthenticationTemplate(
            SecurityInfo.idPACEDHGMAESCBCCMAC128,
            keyReference = profile.credentials.values.first().keyReference,
            domainId = null,
        )
    }

    /**
     * WATCHED TO FAIL BEFORE THE FIX: the warning was read as `WrongPin(2)` and
     * PACE stopped, so after one mistyped PIN this library would never try the
     * PIN again. A counter on MSE:Set AT is a warning; nothing has been verified.
     */
    @Test
    fun aRetryCounterWarningOnMSESetATLetsPACEContinue() {
        val (session, transport) = sessionOver(ResponseAPDU(ByteArray(0), retryCounter(2)))
        announcePACE(session)
        assertTrue("the announcement was sent and answered", transport.isScriptExhausted)
    }

    /**
     * WATCHED TO FAIL BEFORE THE FIX: one attempt left was reported as
     * `WrongPin(1)` although no PIN had been sent. It is a suspended PIN, which
     * the CAN resumes, and it stops here so the last attempt is never spent.
     */
    @Test
    fun oneAttemptLeftOnMSESetATIsASuspendedPin() {
        val (session, transport) = sessionOver(ResponseAPDU(ByteArray(0), retryCounter(1)))
        val failure = failingWithCardError { announcePACE(session) }
        assertEquals(CardError.PinSuspended, failure)
        assertEquals("nothing after the announcement reached the card", 1, transport.sent.size)
    }

    @Test
    fun noAttemptLeftOnMSESetATIsABlockedMethod() {
        val (session, transport) = sessionOver(ResponseAPDU(ByteArray(0), retryCounter(0)))
        val failure = failingWithCardError { announcePACE(session) }
        assertEquals(CardError.AuthenticationMethodBlocked, failure)
        assertEquals("nothing after the announcement reached the card", 1, transport.sent.size)
    }

    /** A counter still means a wrong PIN where a PIN WAS checked: VERIFY. */
    @Test
    fun aRetryCounterOutsideMSESetATIsStillAWrongPin() {
        val (session, _) = sessionOver(ResponseAPDU(ByteArray(0), retryCounter(2)))
        val failure = failingWithCardError { session.transmit(anyCommand()) }
        assertTrue("VERIFY's counter keeps its ISO meaning", failure is CardError.WrongPin && failure.attemptsLeft == 2)
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    /** A command whose fields mean nothing; only its status word is under test. */
    private fun anyCommand(): CommandAPDU = CommandAPDU(cla = 0, ins = 0, p1 = 0, p2 = 0)

    private fun pattern(text: String): StatusWordPattern = checkNotNull(StatusWordPattern.parse(text))

    private fun failingWithCardError(body: suspend () -> Unit): CardError = try {
        runBlocking { body() }
        throw AssertionError("the call succeeded where a CardError was required")
    } catch (expected: CardError) {
        expected
    }

    private companion object {
        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SEQUENCE tag. */
        const val SEQUENCE_TAG: Byte = 0x30

        /** The BER header a chunked read learns a structure's length from. */
        const val HEADER_OCTETS = 4

        /** spec-cite ISO 7816-4 §5.1 — the largest response a short Le can ask for. */
        const val SHORT_LE_CEILING = 256

        const val STEP_UNDER_TEST = "stepUnderTest"

        /** A file the fictional profile can select with no parent of its own. */
        const val SELECTABLE_FILE = "signingApp"

        const val PROFILE_MEANING = "PROFILE_OUTRANKS_ISO"
    }
}
