/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.certificates.CardCertificate
import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.ProfileValue
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.transport.CardTransportChain
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * `"signatureLength": "auto"` — the length a key slot signs at, read from the
 * certificate the operation has already read, instead of a number the profile
 * author had to guess.
 *
 * WHY IT EXISTS. On the first real card the profile asked for more octets than
 * the card's key produces, the card answered with a warning instead of success,
 * and signing failed. The card's own certificate already carried the right
 * answer.
 *
 * Every key here is generated, every name invented, and no certificate is
 * signed: the length comes from the public key alone.
 */
class AutomaticSignatureLengthTest {

    // ── Reading the length off a certificate ──────────────────────────────

    @Test
    fun anRSACertificateSignsAtItsModulusLength() {
        assertEquals(
            SyntheticCertificates.RSA_OCTETS,
            CardCertificate.signatureLength(SyntheticCertificates.rsa(), CardKeyType.rsa),
        )
    }

    // spec-cite BSI TR-03111 §5.2.1 — an ECDSA signature in plain format is
    // r || s, each the length of the curve order: 2 × 32 octets on a 256-bit
    // curve, 2 × 48 on a 384-bit one. Nothing below is a card's key reference.
    @Test
    fun anECCertificateSignsAtTwiceItsCurveOrder() {
        assertEquals(64, CardCertificate.signatureLength(SyntheticCertificates.ec("brainpoolP256r1"), CardKeyType.ec))
        assertEquals(96, CardCertificate.signatureLength(SyntheticCertificates.ec("secp384r1"), CardKeyType.ec))
    }

    @Test
    fun aKeyOfTheOtherKindHasNoLength() {
        assertNull(CardCertificate.signatureLength(SyntheticCertificates.rsa(), CardKeyType.ec))
        assertNull(CardCertificate.signatureLength(SyntheticCertificates.ec("brainpoolP256r1"), CardKeyType.rsa))
    }

    @Test
    fun anUnreadableCertificateIsATypedError() {
        try {
            CardCertificate.signatureLength("not a certificate".toByteArray(), CardKeyType.rsa)
            fail("expected MalformedCertificate")
        } catch (expected: CardError.MalformedCertificate) {
            // expected
        }
    }

    // ── The profile's side ────────────────────────────────────────────────

    @Test
    fun autoLoadsAsALengthToReadLater() {
        val slot = Fixtures.profile(automaticRSA).key("signing").slot(CardKeyType.rsa)
        assertNull("auto is carried as no fixed length", slot?.signatureLength)
    }

    @Test
    fun anyOtherWordIsRefusedAtLoad() {
        try {
            Fixtures.profile(Fixtures.mutating(Fixtures.EXAMPLE_CARD, FIXED_RSA, "\"signatureLength\": \"max\""))
            fail("expected the load to refuse a word other than auto")
        } catch (expected: ProfileError.InvalidValue) {
            assertTrue(expected.path.endsWith("signatureLength"))
        }
    }

    @Test
    fun theLengthIsReadFromTheCertificateInTheContext() {
        val context = OperationContext(CardKeyType.rsa)
        context[ContextKey.certificate] = RuntimeValue.Bytes(SyntheticCertificates.rsa())
        assertEquals(SyntheticCertificates.RSA_OCTETS, interpreter(automaticRSA).resolveInt(SIGNATURE_LENGTH, context))
    }

    @Test
    fun withNoCertificateReadYetAutoRefusesRatherThanGuesses() {
        val failure =
            profileErrorFrom {
                interpreter(automaticRSA).resolveInt(SIGNATURE_LENGTH, OperationContext(CardKeyType.rsa))
            }
        assertTrue(failure is ProfileError.InvalidValue)
        assertTrue("the message says what is missing", failure.message!!.contains(ContextKey.certificate))
    }

    @Test
    fun aCertificateForTheOtherKeyTypeIsRefused() {
        val automaticEC = Fixtures.mutating(Fixtures.EXAMPLE_CARD, FIXED_EC, "\"signatureLength\": \"auto\"")
        val context = OperationContext(CardKeyType.ec)
        context[ContextKey.certificate] = RuntimeValue.Bytes(SyntheticCertificates.rsa())
        val failure = profileErrorFrom { interpreter(automaticEC).resolveInt(SIGNATURE_LENGTH, context) }
        assertTrue(failure is ProfileError.InvalidValue)
    }

    @Test
    fun aFixedLengthIsStillUsedAsWritten() {
        val context = OperationContext(CardKeyType.rsa)
        assertEquals(512, interpreter(Fixtures.EXAMPLE_CARD).resolveInt(SIGNATURE_LENGTH, context))
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private val automaticRSA: String =
        Fixtures.mutating(Fixtures.EXAMPLE_CARD, FIXED_RSA, "\"signatureLength\": \"auto\"")

    private fun interpreter(json: String): StepInterpreter = StepInterpreter(
        CardSession(
            Fixtures.profile(json),
            CardTransportChain(ScriptedCardTransport(emptyList()), recording = false, logging = false),
        ),
    )

    private fun profileErrorFrom(body: () -> Unit): ProfileError = try {
        body()
        throw AssertionError("expected a ProfileError")
    } catch (expected: ProfileError) {
        expected
    }

    private companion object {
        const val FIXED_RSA = "\"signatureLength\": 512"
        const val FIXED_EC = "\"signatureLength\": 256"

        val SIGNATURE_LENGTH = ProfileValue.Reference("keys.signing.signatureLength")
    }
}
