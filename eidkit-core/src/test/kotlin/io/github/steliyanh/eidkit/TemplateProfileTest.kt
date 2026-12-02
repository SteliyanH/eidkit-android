/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.EIDReader
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.CardProfileLoader
import io.github.steliyanh.eidkit.profile.FileSelectionMode
import io.github.steliyanh.eidkit.profile.ProfileStepKind
import io.github.steliyanh.eidkit.protocols.CardAccess
import io.github.steliyanh.eidkit.protocols.PACEInfo
import io.github.steliyanh.eidkit.session.CardSessionStatus
import io.github.steliyanh.eidkit.session.DirectCardConnection
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * **THE SHIPPED TEMPLATE IS EXECUTED, NOT JUST PUBLISHED.**
 *
 * `template-profile.json` is what somebody holding an undocumented card copies
 * and edits, and `docs/CARD-PROFILE.md` explains it field by field. It used to
 * be nine sections, six of them empty: it proved the loader accepted a profile
 * and taught nothing.
 *
 * A worked example that is never run rots — the document goes on describing a
 * profile the loader stopped accepting two refactors ago, and the first person
 * to find out is the one who copied it. So the template is loaded through the
 * real loader, validated through the real accessors, and driven through the real
 * interpreter against [SimulatedCard]: the same peer [CeremonyTest] uses, which
 * runs the chip's half of PACE and refuses a terminal whose authentication token
 * does not verify.
 *
 * IT DESCRIBES NO CARD. Every value in it is invented and several of them spell
 * English words in hexadecimal, which is how they were chosen. Its `card.id` is
 * the literal string held in `CardProfileLoader.templateCardIdentifier`, which
 * is the handle a host is told to refuse at start-up.
 *
 * Mirrors the twin's `TemplateProfileTests`, assertion for assertion.
 */
class TemplateProfileTest {

    private val cardAccessNumber = "opener"
    private val holderPassword = "unlock"

    /**
     * EIGHT characters, because the template's `puk` credential declares a
     * length of eight and the library checks it BEFORE sending — which is the
     * point of that field, and which the twin's suite discovered the hard way on
     * a nine-character value.
     */
    private val resetPassword = "unblock1"

    // A real certificate, because the template's key slots say "auto": the
    // signature length is read off this file's public key.
    private val holderFile = SyntheticCertificates.rsa()
    private val issuerFileOne = syntheticFile(size = 160)
    private val issuerFileTwo = syntheticFile(size = 130)

    private fun template(): CardProfile = CardProfileLoader.template()

    private fun syntheticFile(size: Int): ByteArray = ByteArray(size) { ((it + size) % 251 + 1).toByte() }

    /**
     * spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SET and SEQUENCE tags, and
     * BSI TR-03110 part 3 §A.1.1 for the PACEInfo body. Encoding, not card.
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
                    holderPassword.toByteArray(Charsets.UTF_8),
                profile.credential(ContextKey.puk).keyReference to
                    resetPassword.toByteArray(Charsets.UTF_8),
            ),
        )
        return SimulatedCard(
            files = mapOf(
                SimulatedCard.hexOf(profile.file("cardAccessFile").identifier) to access,
                SimulatedCard.hexOf(profile.file("holderCertificate").identifier) to holderFile,
                SimulatedCard.hexOf(profile.file("issuerCertificateOne").identifier) to issuerFileOne,
                SimulatedCard.hexOf(profile.file("issuerCertificateTwo").identifier) to issuerFileTwo,
            ),
            chip = chip,
            signature = { length -> ByteArray(length) { ((it % 241) + 7).toByte() } },
        )
    }

    private fun writesSeenBy(card: SimulatedCard): Int = card.exchanges.count { it.plain.ins == CHANGE_REFERENCE_DATA }

    // ── It is a real profile, and it names itself ─────────────────────────

    /**
     * **THE HANDLE A HOST REFUSES AT START-UP.** The template used to be
     * harmless because it was empty and could not act. It can act now, so the
     * property that replaces its inertness is that it NAMES ITSELF, and a host
     * is told in one line how to check.
     */
    @Test
    fun theTemplateNamesItselfSoAHostCanRefuseIt() {
        val template = template()
        assertEquals(CardProfileLoader.templateCardIdentifier, template.cardIdentifier)
        assertTrue(
            "isTemplate is about EMPTINESS and the shipped template is no longer empty",
            !template.isTemplate,
        )
    }

    /**
     * The empty shape still loads, because a profile being written is empty
     * before it is finished. That is what `isTemplate` is for, and it is a
     * different question from "is this the shipped file".
     */
    @Test
    fun anEmptyProfileStillLoadsAndIsStillCalledATemplate() {
        assertTrue(Fixtures.profile(Fixtures.EMPTY_TEMPLATE).isTemplate)
    }

    /**
     * **THE ANTI-EMPTINESS CONTROL.** The whole complaint against the previous
     * template was that six of its nine sections were `{}`. If one of them ever
     * goes back to being empty, this is what says so.
     */
    @Test
    fun noSectionOfTheTemplateIsEmpty() {
        val template = template()
        assertTrue(template.files.isNotEmpty())
        assertTrue(template.fileGroups.isNotEmpty())
        assertTrue(template.credentials.isNotEmpty())
        assertTrue(template.keys.isNotEmpty())
        assertTrue(template.operations.isNotEmpty())
        // The status word table is the one section without a public emptiness
        // test, so it is checked through the behaviour it exists for.
        //
        // The warning below is the standard's own, identical on every ISO 7816-4
        // card, and the template demonstrates the WILDCARD form of it rather
        // than any card's meaning. The marker sits on the literal's own line
        // because the scanner reports a run at the end of its rolling window,
        // which can be several lines past the literal.
        val retryCounterWarning = StatusWord(0x63C2) // spec-cite ISO/IEC 7816-4 §5.1.3, the retry-counter warning
        assertNotNull(
            "the template demonstrates a status word given a card-specific meaning",
            template.statusWords.error(retryCounterWarning),
        )
    }

    // ── What the document claims about it ─────────────────────────────────

    @Test
    fun itDefinesEveryOperationTheLibraryLooksFor() {
        template().validate(StandardOperation.all)
    }

    /**
     * docs/API-NAMES.md §6.1 and the credential note in `docs/CARD-PROFILE.md`:
     * a `pace` step reads its password out of the context under THE CREDENTIAL'S
     * OWN NAME, and the convenience methods write theirs under fixed names. The
     * template is named the way that works, and this is what says so.
     */
    @Test
    fun itsCredentialsAreNamedTheWayTheConvenienceMethodsFillTheContext() {
        assertEquals(
            setOf(ContextKey.can, ContextKey.pin, ContextKey.puk),
            template().credentials.keys,
        )
    }

    @Test
    fun itDemonstratesAllFourSelectionModes() {
        assertEquals(
            "the document tabulates four modes; the template must show all four",
            FileSelectionMode.entries.toSet(),
            template().files.values.map { it.mode }.toSet(),
        )
    }

    /**
     * The document tabulates eight step kinds. Seven of them are demonstrated;
     * `generalAuthenticate` is deliberately not, because the PACE ceremony sends
     * its own and a hand-written one in this template would be a step no card
     * would answer. The document says so in the same words.
     */
    @Test
    fun itDemonstratesEveryStepKindTheDocumentSaysItDoes() {
        val used = template().operations.values.flatMap { operation -> operation.steps.map { it.kind } }.toSet()
        assertEquals(
            ProfileStepKind.entries.toSet() - ProfileStepKind.generalAuthenticate,
            used,
        )
    }

    @Test
    fun itDemonstratesTheOptionalStepFieldsTheDocumentExplains() {
        val template = template()
        val steps = template.operations.values.flatMap { it.steps }
        assertTrue("expectSw is explained and must be shown", steps.any { it.expectSw.isNotEmpty() })
        assertTrue("onSw is explained and must be shown", steps.any { it.onSw.isNotEmpty() })
        assertTrue("wholeFile is explained and must be shown", steps.any { it.readWholeFile })
        assertTrue("le is explained and must be shown", steps.any { it.le != null })
        assertTrue("under is explained and must be shown", template.files.values.any { it.under != null })
    }

    // ── It actually works ─────────────────────────────────────────────────

    /**
     * **THE WHOLE CEREMONY, THROUGH THE PUBLISHED TEMPLATE.** If somebody copies
     * this file and changes nothing but the values, this is what they get.
     */
    @Test
    fun theWholeCeremonyRunsAgainstTheTemplate() = runBlocking {
        val template = template()
        val card = card(template)
        val connection = DirectCardConnection(card)

        val signed = EIDReader(template, connection).signChallenge(
            challenge = "a challenge to be signed",
            pin = holderPassword,
            can = cardAccessNumber,
            keyType = CardKeyType.rsa,
        )

        assertEquals(
            "the template reads its signature length off the certificate",
            null,
            checkNotNull(template.key("signing").slot(CardKeyType.rsa)).signatureLength,
        )
        val signatureLength = SyntheticCertificates.RSA_OCTETS
        assertEquals(signatureLength, signed.signature.size)
        assertArrayEquals(holderFile, signed.certificate)
        assertEquals(
            "the chain is a SEQUENCE, in the order the file group lists it",
            2,
            signed.certificateChain.size,
        )
        assertArrayEquals(issuerFileOne, signed.certificateChain[0])
        assertArrayEquals(issuerFileTwo, signed.certificateChain[1])
        assertEquals(
            "the card access number in establishSession, the PIN inside the operation",
            2,
            card.completedPACERuns,
        )
        assertEquals(
            listOf(
                CardSessionStatus.EstablishingSecureChannel,
                CardSessionStatus.Running(StandardOperation.signChallenge),
            ).map { it.toString() },
            connection.statuses.map { it.toString() },
        )
    }

    /**
     * The template's `changePin` reads the holder's certificate before it
     * writes, which is what gives a pre-write check something to look at. This
     * is the document's claim about that, executed.
     */
    @Test
    fun theTemplatesChangePinCanBeStoppedBeforeItWrites() {
        val template = template()
        val card = card(template)
        var seen: ByteArray? = null

        try {
            runBlocking {
                EIDReader(template, DirectCardConnection(card))
                    .changePin(holderPassword, "second", cardAccessNumber) { context ->
                        seen = context[ContextKey.certificate]?.bytesValue
                        throw IllegalStateException("the certificate is not the signed-in holder's")
                    }
            }
            throw AssertionError("the refusal did not reach the caller")
        } catch (expected: IllegalStateException) {
            assertEquals("the certificate is not the signed-in holder's", expected.message)
        }

        assertArrayEquals(
            "the check saw the certificate the template reads before it writes",
            holderFile,
            seen,
        )
        assertEquals("the template wrote to the card after the check refused", 0, writesSeenBy(card))
    }

    /**
     * And it writes when the check permits, so the test above is not passing
     * because the template cannot write at all.
     */
    @Test
    fun theTemplatesChangePinWritesWhenTheCheckPermits() = runBlocking {
        val template = template()
        val card = card(template)
        EIDReader(template, DirectCardConnection(card))
            .changePin(holderPassword, "second", cardAccessNumber) { }
        assertEquals(1, writesSeenBy(card))
    }

    /** The unblock path too, on the same template, with the PUK as its password. */
    @Test
    fun theTemplatesUnblockRunsAndCarriesTheSameSeam() = runBlocking {
        val template = template()
        val card = card(template)
        var seen: ByteArray? = null

        EIDReader(template, DirectCardConnection(card))
            .unblockCard(resetPassword, "second", cardAccessNumber) { context ->
                seen = context[ContextKey.certificate]?.bytesValue
            }

        assertArrayEquals(holderFile, seen)
        assertEquals(1, writesSeenBy(card))
    }

    private companion object {
        /** spec-cite ISO/IEC 7816-8 §5.4 — the CHANGE REFERENCE DATA instruction byte. */
        const val CHANGE_REFERENCE_DATA: Byte = 0x24

        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SEQUENCE tag. */
        const val SEQUENCE_TAG: Byte = 0x30

        /** spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SET tag. */
        const val SET_TAG: Byte = 0x31

        /** spec-cite BSI TR-03110 part 3 §A.1.1 — a PACE security info version. */
        const val SECURITY_INFO_VERSION = 2
    }
}
