/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.EIDReader
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.protocols.CardAccess
import io.github.steliyanh.eidkit.protocols.PACEInfo
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.session.DirectCardConnection
import io.github.steliyanh.eidkit.transport.CardTransportChain
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * **THE SEAM BETWEEN READING A CARD AND WRITING TO IT.**
 *
 * Both applications this library is extracted from read the certificate off the
 * card, compared an identifier in it against the signed-in user, and refused to
 * change the PIN when the two did not match. `EIDReader.changePin` could not
 * express that at all: it ran a whole step list and returned nothing until the
 * list was finished. A host migrating here either dropped the check or rebuilt
 * the operation out of `run`.
 *
 * `PreWriteCheck` is the answer, and these are its obligations:
 *
 *  1. it SEES what the card returned, inside the same session;
 *  2. throwing from it sends ZERO WRITE COMMANDS — not "the write fails", the
 *     write never reaches the card, which is COUNTED here rather than argued;
 *  3. the caller's error comes back UNCHANGED, in the caller's own type;
 *  4. a caller who does not want it writes nothing extra;
 *  5. a check that could never fire is refused BEFORE the card is reached.
 *
 * It runs against [SimulatedCard], the same peer [CeremonyTest] uses: a chip
 * that runs its half of PACE for real and refuses a terminal whose
 * authentication token does not verify. Nothing here is scripted, so "no write
 * reached the card" is a fact about a transport that would have answered one.
 *
 * Mirrors the twin's `PreWriteCheckTests`, assertion for assertion.
 */
class PreWriteCheckTest {

    /** A refusal that belongs to nobody but the host. */
    private class HolderMismatch(val expected: String, val found: String) :
        Exception("expected $expected, found $found")

    private val cardAccessNumber = "opener"
    private val personalIdentificationNumber = "unlock"
    private val holderFile = syntheticFile(size = 200)

    /**
     * [Fixtures.CEREMONY_CARD] with two edits and no third.
     *
     *  * every step list that writes reads the holder's file FIRST, so there is
     *    something for a check to inspect. The replacement is anchored on the
     *    writing step and therefore applies to BOTH writing operations, which is
     *    the point: the rule is one rule.
     *  * `unblockCard` requires the credential this card's `establishSession`
     *    actually establishes.
     */
    private fun profileText(): String = Fixtures.mutating(
        Fixtures.mutating(
            Fixtures.CEREMONY_CARD,
            """"requires": ["pace:resetCode"]""",
            """"requires": ["pace:${ContextKey.pin}"]""",
        ),
        """{ "op": "changeReferenceData"""",
        """{ "op": "readBinary", "file": "holderCert", "into": "${ContextKey.certificate}", """ +
            """"wholeFile": true },
            { "op": "changeReferenceData"""",
    )

    /**
     * The same profile with its writing step written TWICE, so "the check runs
     * once per operation" can be told apart from "once per write". Built by
     * duplicating the line rather than by writing a second step out, so this
     * file still names no command parameter of its own.
     */
    private fun profileTextWritingTwice(): String = profileText().lines().flatMap { line ->
        if (line.contains("changeReferenceData")) listOf("$line,", line) else listOf(line)
    }.joinToString("\n")

    /**
     * [profileText] with its second credential renamed from the PIN to the PUK,
     * so `EIDReader.unblockCard` — which supplies a PUK and no PIN — can reach a
     * card at all. `establishSession` then runs its second PACE against the
     * credential the unblock call actually fills, which is what a real unblock
     * profile does and what the ceremony fixture, built for signing, does not.
     */
    private fun unblockProfileText(): String = Fixtures.mutating(profileText(), ContextKey.pin, ContextKey.puk)

    private fun profile(): CardProfile = Fixtures.profile(profileText())

    private fun syntheticFile(size: Int): ByteArray = ByteArray(size) { ((it + size) % 251 + 1).toByte() }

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

    private fun card(profile: CardProfile, secondCredential: String = ContextKey.pin): SimulatedCard {
        val access = cardAccessBytes()
        val chip = PACEChip(
            cardAccess = CardAccess.parse(access),
            nonce = SpecVectors.named("pace-mapping-brainpoolP256r1").inputHex("nonceHex"),
            passwords = mapOf(
                profile.credential(ContextKey.can).keyReference to
                    cardAccessNumber.toByteArray(Charsets.UTF_8),
                profile.credential(secondCredential).keyReference to
                    personalIdentificationNumber.toByteArray(Charsets.UTF_8),
            ),
        )
        // Keyed by identifiers read out of the profile at run time. Nothing in
        // this file names one, so the card and the profile cannot drift apart.
        return SimulatedCard(
            files = mapOf(
                SimulatedCard.hexOf(profile.file("parameterFile").identifier) to access,
                SimulatedCard.hexOf(profile.file("holderCert").identifier) to holderFile,
                SimulatedCard.hexOf(profile.file("issuerCertOne").identifier) to syntheticFile(120),
                SimulatedCard.hexOf(profile.file("issuerCertTwo").identifier) to syntheticFile(90),
            ),
            chip = chip,
            signature = { length -> ByteArray(length) { ((it % 241) + 7).toByte() } },
        )
    }

    private fun writesSeenBy(card: SimulatedCard): Int = card.exchanges.count { it.plain.ins == CHANGE_REFERENCE_DATA }

    // ── 1. It sees what the card returned ─────────────────────────────────

    @Test
    fun theCheckSeesWhatTheCardReturnedAndTheWriteFollows() = runBlocking {
        val profile = profile()
        val card = card(profile)
        val reader = EIDReader(profile, DirectCardConnection(card))

        var seen: ByteArray? = null
        var writesAtCheckTime = -1
        reader.changePin(personalIdentificationNumber, "second", cardAccessNumber) { context ->
            seen = context[ContextKey.certificate]?.bytesValue
            writesAtCheckTime = writesSeenBy(card)
        }

        assertArrayEquals(
            "the check was handed the octets the card served, not a copy of something else",
            holderFile,
            seen,
        )
        assertEquals("the check ran BEFORE the write, not after it", 0, writesAtCheckTime)
        assertEquals("the write happened when the check did not object", 1, writesSeenBy(card))
    }

    // ── 2. Aborting sends zero write commands ─────────────────────────────

    /**
     * **THE COUNT IS THE PROOF.** Not "the write failed" — the write was never
     * encoded and never reached a transport that would have answered it.
     */
    @Test
    fun abortingSendsZeroWriteCommands() {
        val profile = profile()
        val card = card(profile)
        val reader = EIDReader(profile, DirectCardConnection(card))

        try {
            runBlocking {
                reader.changePin(personalIdentificationNumber, "second", cardAccessNumber) {
                    throw HolderMismatch("the signed-in holder", "somebody else")
                }
            }
            throw AssertionError("the refusal did not reach the caller")
        } catch (expected: HolderMismatch) {
            assertEquals("somebody else", expected.found)
        }

        assertEquals("a write command reached the card after the check refused", 0, writesSeenBy(card))
        assertTrue("the session ran: the check is inside it, not before it", card.exchanges.isNotEmpty())
    }

    /**
     * The same card, run twice: once refusing and once not. The refusing run
     * stops EXACTLY one exchange short, and that exchange is the write.
     */
    @Test
    fun theAbortStopsExactlyOneExchangeShort() {
        val allowedProfile = profile()
        val allowedCard = card(allowedProfile)
        runBlocking {
            EIDReader(allowedProfile, DirectCardConnection(allowedCard))
                .changePin(personalIdentificationNumber, "second", cardAccessNumber) { }
        }

        val refusedProfile = profile()
        val refusedCard = card(refusedProfile)
        try {
            runBlocking {
                EIDReader(refusedProfile, DirectCardConnection(refusedCard))
                    .changePin(personalIdentificationNumber, "second", cardAccessNumber) {
                        throw HolderMismatch("a", "b")
                    }
            }
        } catch (expected: HolderMismatch) {
            assertEquals("b", expected.found)
        }

        assertEquals(
            "the refusal cost exactly the write and nothing else",
            allowedCard.exchanges.size - 1,
            refusedCard.exchanges.size,
        )
        assertEquals(1, writesSeenBy(allowedCard))
        assertEquals(0, writesSeenBy(refusedCard))
    }

    // ── 3. The caller's error comes back unchanged ────────────────────────

    /**
     * It is the SAME VALUE, in the caller's own type. Not wrapped in a
     * `CardError`, not flattened into a `ProfileError`, not re-described. This
     * is the third member of a set the manifest already rules on: the
     * `withTransport` body's error and a `NativeOperation`'s come back unchanged
     * for the same reason (docs/API-NAMES.md §3.1).
     */
    @Test
    fun theCallersErrorComesBackUnchanged() {
        val profile = profile()
        val card = card(profile)
        val reader = EIDReader(profile, DirectCardConnection(card))
        val refusal = HolderMismatch("the signed-in holder", "another holder")

        try {
            runBlocking {
                reader.changePin(personalIdentificationNumber, "second", cardAccessNumber) { throw refusal }
            }
            throw AssertionError("the refusal did not reach the caller")
        } catch (caught: HolderMismatch) {
            assertTrue("it is the same object, not a reconstruction", caught === refusal)
            assertEquals("the signed-in holder", caught.expected)
            assertEquals("another holder", caught.found)
        }
    }

    // ── 4. unblockCard shares the gap and shares the seam ─────────────────

    @Test
    fun unblockCardCarriesTheSameSeamAndTheSameProof() {
        val profile = Fixtures.profile(unblockProfileText())
        val card = card(profile, secondCredential = ContextKey.puk)
        val reader = EIDReader(profile, DirectCardConnection(card))
        var seen: ByteArray? = null

        try {
            runBlocking {
                // The PUK is the password this variant's second PACE run
                // establishes, so it carries the value the chip was built with.
                reader.unblockCard(personalIdentificationNumber, "second", cardAccessNumber) { context ->
                    seen = context[ContextKey.certificate]?.bytesValue
                    throw HolderMismatch("the holder", "not the holder")
                }
            }
            throw AssertionError("the refusal did not reach the caller")
        } catch (expected: HolderMismatch) {
            assertEquals("not the holder", expected.found)
        }

        assertArrayEquals("the unblock check saw the same certificate", holderFile, seen)
        assertEquals("an unblock wrote a PIN after the check refused", 0, writesSeenBy(card))
    }

    // ── 5. The escape hatch carries it too ────────────────────────────────

    /**
     * `run` is what a host reaches for when its profile defines an operation
     * this library has never heard of. Leaving the seam off it would put the
     * check out of reach exactly where a host has most need of it.
     */
    @Test
    fun runCarriesTheSameSeam() {
        val profile = profile()
        val card = card(profile)
        val reader = EIDReader(profile, DirectCardConnection(card))
        val context = OperationContext(
            CardKeyType.rsa,
            mapOf(
                ContextKey.can to RuntimeValue.Text(cardAccessNumber),
                ContextKey.pin to RuntimeValue.Text(personalIdentificationNumber),
                ContextKey.newPin to RuntimeValue.Text("second"),
            ),
        )

        try {
            runBlocking {
                reader.run(StandardOperation.changePin, context) { throw HolderMismatch("x", "y") }
            }
            throw AssertionError("run did not honour the check")
        } catch (expected: HolderMismatch) {
            assertEquals("y", expected.found)
        }
        assertEquals(0, writesSeenBy(card))
    }

    // ── 5a. And so do the two conveniences that used to say they did not ──

    /**
     * `signChallenge` NOW CARRIES THE SEAM, AND THE SNAPSHOT HAS THE CERTIFICATE
     * IN IT.
     *
     * ## WHAT WAS THERE BEFORE
     *
     * A comment: "NO PRE-WRITE CHECK, AND NOT BY OVERSIGHT: signing mutates
     * nothing, and the certificate this operation reads is RETURNED, so a caller
     * inspects it afterwards with nothing lost." Two things were wrong with it. It
     * asserted what a step list the PROFILE writes does, which is the one thing
     * this library must not do. And "inspects it afterwards" is not the same
     * offer: afterwards is after the card has already done whatever the profile
     * told it to.
     *
     * ## WHY THE PARAMETER RATHER THAN ONLY A REFUSAL
     *
     * A known write in `signChallenge` is refused at load — that half is
     * decidable. `mse` and `pso` are not: their effect is chosen by parameters the
     * profile supplies, and a signing ceremony genuinely needs both. Where the
     * library cannot know, it does not assert; it gives the host the seam.
     *
     * THIS TEST COULD NOT BE WRITTEN AGAINST THE PRECEDING TREE. It is not that it
     * failed — `signChallenge` had no such parameter, so the file did not compile.
     * That is the strongest form of red there is.
     */
    @Test
    fun signChallengeCarriesTheSeamAndTheSnapshotHasTheCertificate() = runBlocking {
        val profile = profile()
        val completed = card(profile)
        val signature = EIDReader(profile, DirectCardConnection(completed))
            .signChallenge("a challenge", personalIdentificationNumber, cardAccessNumber, CardKeyType.rsa)
        assertTrue(signature.signature.isNotEmpty())
        val exchangesWhenCompleted = completed.exchanges.size

        val aborted = card(profile)
        val reader = EIDReader(profile, DirectCardConnection(aborted))
        var seen: ByteArray? = null
        try {
            reader.signChallenge(
                "a challenge",
                personalIdentificationNumber,
                cardAccessNumber,
                CardKeyType.rsa,
            ) { context ->
                seen = context[ContextKey.certificate]?.bytesValue
                throw HolderMismatch("the signed-in holder", "somebody else")
            }
            throw AssertionError("signChallenge did not honour the check")
        } catch (expected: HolderMismatch) {
            assertEquals("somebody else", expected.found)
        }

        assertArrayEquals(
            "the check was handed the certificate the card served, before anything was signed",
            holderFile,
            seen,
        )
        assertTrue(
            "the abort stopped nothing: the same exchanges reached the card either way",
            aborted.exchanges.size < exchangesWhenCompleted,
        )
        assertTrue("the session ran: the check is inside it, not before it", aborted.exchanges.isNotEmpty())
    }

    /**
     * `readCertificateChain` CARRIES IT TOO, AND FOR A PROFILE THAT GENUINELY ONLY
     * READS IT SAYS SO.
     *
     * The refusal is the RIGHT answer here rather than an awkward one. This
     * fixture's `readCertificateChain` is two reads and a native, every one of
     * which this library can vouch for, so there is nothing for a barrier to stand
     * in front of — and the caller is told that, truthfully, before the card is
     * reached, instead of being handed a check that would silently never fire.
     */
    @Test
    fun readCertificateChainCarriesTheSeamAndRefusesItWhenThereIsNothingToStop() {
        val profile = profile()
        val card = card(profile)
        val reader = EIDReader(profile, DirectCardConnection(card))

        try {
            runBlocking {
                reader.readCertificateChain(personalIdentificationNumber, cardAccessNumber) { }
            }
            throw AssertionError("a check was accepted for an operation with nothing to guard")
        } catch (expected: ProfileError.NoWriteStepToGuard) {
            assertEquals(StandardOperation.readCertificateChain, expected.operation)
        }
        assertTrue("the card was reached before the refusal", card.exchanges.isEmpty())
    }

    // ── 6. A check that could never fire is refused before the card ───────

    @Test
    fun aCheckForAnOperationThatWritesNothingIsRefusedBeforeTheCardIsReached() {
        val profile = profile()
        val card = card(profile)
        val reader = EIDReader(profile, DirectCardConnection(card))

        try {
            runBlocking {
                reader.run(StandardOperation.readCertificateChain, OperationContext(CardKeyType.rsa)) { }
            }
            throw AssertionError("a check was accepted for an operation that writes nothing")
        } catch (expected: ProfileError.NoWriteStepToGuard) {
            assertEquals(StandardOperation.readCertificateChain, expected.operation)
        }
        assertTrue("the card was reached before the refusal", card.exchanges.isEmpty())
    }

    /**
     * The interpreter refuses it too, for an interpreter driven directly. Two
     * checks, two owners, and neither is redundant with the other.
     */
    @Test
    fun theInterpreterRefusesItTooAndBeforeTheFirstStep() {
        val profile = profile()
        val card = card(profile)
        val interpreter = StepInterpreter(
            CardSession(profile, CardTransportChain(card, recording = false, logging = false)),
        )

        try {
            runBlocking {
                interpreter.run(
                    StandardOperation.readCertificateChain,
                    OperationContext(CardKeyType.rsa),
                ) { }
            }
            throw AssertionError("the interpreter accepted a check that could never fire")
        } catch (expected: ProfileError.NoWriteStepToGuard) {
            assertEquals(StandardOperation.readCertificateChain, expected.operation)
        }
        assertTrue("a step ran before the refusal", card.exchanges.isEmpty())
    }

    // ── 7. A host that does not want it pays nothing ──────────────────────

    /**
     * **BEHAVIOUR FROZEN.** The same operation, with and without a check that
     * permits everything, produces the SAME EXCHANGES in the same order. The
     * seam is a place to stand, not a change of what the library does.
     */
    @Test
    fun omittingTheCheckChangesNothingTheCardSees() = runBlocking {
        val withoutProfile = profile()
        val withoutCard = card(withoutProfile)
        EIDReader(withoutProfile, DirectCardConnection(withoutCard))
            .changePin(personalIdentificationNumber, "second", cardAccessNumber)

        val withProfile = profile()
        val withCard = card(withProfile)
        EIDReader(withProfile, DirectCardConnection(withCard))
            .changePin(personalIdentificationNumber, "second", cardAccessNumber) { }

        assertEquals(
            "supplying a permissive check changed what the card was asked",
            withoutCard.exchanges.map { it.plain.ins },
            withCard.exchanges.map { it.plain.ins },
        )
        assertEquals(1, writesSeenBy(withoutCard))
        assertEquals(1, writesSeenBy(withCard))
    }

    // ── 8. It runs once ───────────────────────────────────────────────────

    /**
     * A step list with TWO writing steps still calls the check ONCE, before the
     * first of them. A check that fired per write would be a different promise.
     */
    @Test
    fun theCheckRunsOnceEvenWhenAnOperationWritesTwice() = runBlocking {
        val profile = Fixtures.profile(profileTextWritingTwice())
        val card = card(profile)
        var calls = 0

        EIDReader(profile, DirectCardConnection(card))
            .changePin(personalIdentificationNumber, "second", cardAccessNumber) { calls += 1 }

        assertEquals("the doubled fixture did not write twice", 2, writesSeenBy(card))
        assertEquals("the check ran once per write instead of once per operation", 1, calls)
    }

    private companion object {
        /**
         * spec-cite ISO/IEC 7816-8 §5.4 — the CHANGE REFERENCE DATA instruction
         * byte, from the standard's instruction table. It is what "a write"
         * means to this suite, and counting it is the whole proof.
         */
        const val CHANGE_REFERENCE_DATA: Byte = 0x24

        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SEQUENCE tag. */
        const val SEQUENCE_TAG: Byte = 0x30

        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SET tag. */
        const val SET_TAG: Byte = 0x31

        /** spec-cite BSI TR-03110 part 3 §A.1.1 — a PACE security info version. */
        const val SECURITY_INFO_VERSION = 2
    }
}
