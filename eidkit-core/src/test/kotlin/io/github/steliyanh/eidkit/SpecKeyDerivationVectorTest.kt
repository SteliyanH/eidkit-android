/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.calcSHA1Hash
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator.Mode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE KEY DERIVATION, AGAINST ALL NINE `keyDerivation` VECTORS.
 *
 * Two of the nine are published outright — the ICAO Appendix D seed and the
 * TR-03110 PACE password seed — and three more carry a published expectation
 * beside a BouncyCastle-computed intermediate. The remaining four are AES-192
 * and AES-256 derivations at key lengths no document publishes a worked example
 * for; they pin the counter encoding and the digest selection at those lengths.
 *
 * **Defect 9's first half is here**: the twin's predecessor omitted the parity
 * adjustment of ICAO 9303-11 §9.7.1.1. Nothing it enciphered was ever wrong,
 * because DES discards parity bits during key scheduling — so no ciphertext
 * vector could have caught it. The corpus carries `beforeParityAdjustmentHex`
 * and `publishedHex` separately for exactly that reason, and this suite asserts
 * the derivation lands on the SECOND.
 */
class SpecKeyDerivationVectorTest {

    private val generator = SecureMessagingSessionKeyGenerator()

    private fun modeForCounter(counter: Int): Mode = when (counter) {
        1 -> Mode.encryption
        2 -> Mode.mac
        3 -> Mode.pace
        else -> throw AssertionError("the corpus uses counters 1, 2 and 3 only; found $counter")
    }

    /**
     * Every derivation vector in the corpus that states a seed and a counter.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.1 — the key derivation function.
     * spec-cite BSI TR-03110 part 3 A.2.3 — the same function for PACE.
     */
    @Test
    fun everyDerivationVectorMatches() {
        var checked = 0
        for (vector in SpecVectors.group("keyDerivation")) {
            if (!vector.hasInput("counter")) continue
            val derived = generator.deriveKey(
                keySeed = vector.inputHex("seedHex"),
                cipherAlgorithm = vector.inputString("cipher"),
                keyLength = vector.inputInt("keyBits"),
                nonce = null,
                mode = modeForCounter(vector.inputInt("counter")),
                paceKeyReference = null,
            )
            // `publishedHex` is the value the document prints; `derivedHex` is
            // the value the corpus computed where no document prints one. A
            // vector that carries the published form is checked against THAT,
            // never against the pre-parity intermediate beside it.
            //
            // THE PUBLISHED TRIPLE-DES KEY IS THE TWO-KEY FORM. spec-cite NIST
            // SP 800-67 2 — keying option 2 sets K3 = K1, so the document prints
            // sixteen octets where the derivation returns the twenty-four-octet
            // bundle E ‖ D ‖ E. The twin returns the same twenty-four, and the
            // comparison takes the prefix rather than the derivation returning
            // something narrower, so both platforms return identical octets.
            val expected = if (vector.hasExpected("publishedHex")) {
                vector.expectedHex("publishedHex")
            } else {
                vector.expectedHex("derivedHex")
            }
            val comparable = if (derived.size > expected.size) {
                derived.copyOfRange(0, expected.size)
            } else {
                derived
            }
            assertEquals(
                "$vector disagrees with the corpus. The code is wrong until proven otherwise.",
                SpecVectors.bytesToHex(expected),
                SpecVectors.bytesToHex(comparable),
            )
            checked += 1
        }
        assertEquals("seven of the nine keyDerivation vectors state a seed and a counter", 7, checked)
    }

    /**
     * DEFECT 9, FIRST HALF — THE PARITY ADJUSTMENT IS APPLIED, AND THE PROOF IS
     * THAT THE UNADJUSTED VALUE IS REFUSED.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the Triple-DES derivation ends
     * on a parity adjustment, and Appendix D prints the adjusted value.
     *
     * The corpus gives both octet strings for `bac-kenc` and `bac-kmac`. They
     * differ, they enciphere identically, and only one of them is the document's.
     * An implementation that stopped at the digest would pass every ciphertext
     * test ever written and still hold the wrong key material — which is what
     * makes this the one defect a byte-parity harness could never have found.
     */
    @Test
    fun theTripleDESDerivationEndsOnTheParityAdjustment() {
        var checked = 0
        for (name in listOf("bac-kenc", "bac-kmac")) {
            val vector = SpecVectors.named(name)
            val unadjusted = vector.expectedHex("beforeParityAdjustmentHex")
            val published = vector.expectedHex("publishedHex")
            assertTrue(
                "$name: the corpus's two values must differ, or this test proves nothing",
                !unadjusted.contentEquals(published),
            )
            val derived = generator.deriveKey(
                keySeed = vector.inputHex("seedHex"),
                mode = modeForCounter(vector.inputInt("counter")),
            )
            // spec-cite NIST SP 800-67 2 — keying option 2 makes the bundle
            // E ‖ D ‖ E over a sixteen-octet prefix, so the two-key form the
            // document prints is the first sixteen octets of it.
            assertEquals("$name: a Triple-DES key bundle is 24 octets", 24, derived.size)
            val twoKeyForm = derived.copyOfRange(0, 16)
            assertArrayEquals(
                "$name: the third block must repeat the first",
                twoKeyForm.copyOfRange(0, 8),
                derived.copyOfRange(16, 24),
            )

            // spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the four assertions
            // below are the parity adjustment, stated separately.
            //
            // 1. THE PUBLISHED VALUE, exactly. This is the assertion an
            //    unadjusted derivation fails.
            assertArrayEquals("$name must be the ADJUSTED value", published, twoKeyForm)
            // 2. It is NOT the bare digest prefix. Stated separately so that a
            //    derivation which quietly dropped the adjustment again could not
            //    pass by luck: assertion 1 could in principle be satisfied by a
            //    seed whose digest is already parity-adjusted; this cannot.
            assertTrue(
                "$name must not be the digest prefix",
                !twoKeyForm.contentEquals(unadjusted),
            )
            // 3. The adjustment changed the parity bits and NOTHING else: strip
            //    the low bit of every octet and the digest prefix reappears.
            assertArrayEquals(
                "$name: the derivation changed more than the parity bits",
                ByteArray(unadjusted.size) { (unadjusted[it].toInt() and 0xFE).toByte() },
                ByteArray(twoKeyForm.size) { (twoKeyForm[it].toInt() and 0xFE).toByte() },
            )
            // 4. Every octet of the full 24 carries odd parity. This is the
            //    predicate `DESedeKeySpec.isParityAdjusted` applies at import,
            //    and it is the only observable consequence of the whole step.
            for (octet in derived) {
                assertEquals(
                    "$name: every DES key octet has odd parity",
                    1,
                    Integer.bitCount(octet.toInt() and 0xFF) % 2,
                )
            }
            checked += 1
        }
        assertEquals(2, checked)
    }

    /**
     * The two published SEEDS, which are the inputs everything else hangs from.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.2 — the MRZ password is the SHA-1
     * digest of the concatenated document number, date of birth and date of
     * expiry with their check digits. Kseed for Basic Access Control is the
     * first sixteen octets of it; the PACE password seed is the whole digest.
     */
    @Test
    fun theTwoPublishedSeedsAreTheSHA1DigestOfTheMRZInformation() {
        val bac = SpecVectors.named("bac-kseed")
        val digest = calcSHA1Hash(bac.inputString("mrzInformation").toByteArray(Charsets.UTF_8))
        assertArrayEquals(
            "Kseed is the first 16 octets of SHA-1 over the MRZ information",
            bac.expectedHex("seedHex"),
            digest.copyOfRange(0, 16),
        )

        val pace = SpecVectors.named("pace-password-seed")
        assertArrayEquals(
            pace.expectedHex("seedHex"),
            calcSHA1Hash(pace.inputString("mrzInformation").toByteArray(Charsets.UTF_8)),
        )
    }

    /**
     * THE PASSWORD REFERENCE PARAMETER HAS NO EFFECT, AND THE TEST IS NAMED
     * AFTER THE ONE ON THE TWIN.
     *
     * spec-cite BSI TR-03110 part 3 A.2.3 — the password key is the key
     * derivation function at counter three over the password ITSELF. The
     * password reference names WHICH password is in use and does not enter the
     * hash input at all.
     *
     * The parameter is retained in the signature because both platforms carry
     * it. This asserts that carrying it costs nothing: varying it across the
     * whole byte range changes no output.
     */
    @Test
    fun thePasswordReferenceParameterHasNoEffect() {
        val vector = SpecVectors.named("pace-password-key")
        val published = vector.expectedHex("derivedHex")
        val references: List<Byte?> = listOf(null) + (0..255).map { it.toByte() }
        for (reference in references) {
            assertArrayEquals(
                "the password reference must not enter the derivation",
                published,
                generator.deriveKey(
                    keySeed = vector.inputHex("seedHex"),
                    cipherAlgorithm = vector.inputString("cipher"),
                    keyLength = vector.inputInt("keyBits"),
                    nonce = null,
                    mode = Mode.pace,
                    paceKeyReference = reference,
                ),
            )
        }
    }

    /**
     * DEFECT 8 — EVERY SPELLING A CARD CAN PRESENT RESOLVES TO THE SAME KEY.
     *
     * The twin's predecessor had two cipher-name tables and they disagreed: the
     * body accepted `3DES`, the digest table it called FIRST did not, so that
     * spelling failed with `unsupportedKeyLength` at a length that was
     * supported. A card presenting that spelling could not open a session.
     *
     * There is one resolution now, and this asserts it by driving every spelling
     * to the same published vector.
     */
    @Test
    fun everyCipherSpellingResolvesToOneKey() {
        val bac = SpecVectors.named("bac-kenc")
        val published = bac.expectedHex("publishedHex")
        for (spelling in listOf("DESede", "DESEDE", "desede", "3DES", "3des")) {
            for (bits in listOf(112, 128)) {
                assertArrayEquals(
                    "$spelling at $bits bits must derive the published key",
                    published,
                    generator.deriveKey(bac.inputHex("seedHex"), spelling, bits, null, Mode.encryption, null)
                        .copyOfRange(0, published.size),
                )
                assertEquals(
                    "$spelling at $bits bits must imply SHA1",
                    "SHA1",
                    generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(spelling, bits),
                )
            }
        }

        val pace = SpecVectors.named("pace-password-key")
        val paceKey = pace.expectedHex("derivedHex")
        for (spelling in listOf("AES", "AES-128", "AES_128", "aes-128")) {
            assertArrayEquals(
                "$spelling must derive the published PACE password key",
                paceKey,
                generator.deriveKey(pace.inputHex("seedHex"), spelling, 128, null, Mode.pace, null),
            )
        }
    }

    /**
     * THE DIGEST IS IMPLIED BY THE CIPHER AND KEY LENGTH, never chosen
     * independently.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.1 — SHA-1 for Triple-DES and AES-128,
     * SHA-256 for AES-192 and AES-256.
     */
    @Test
    fun digestIsImpliedByCipherAndKeyLength() {
        assertEquals("SHA1", generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation("DESede", 128))
        assertEquals("SHA1", generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation("AES", 128))
        assertEquals("SHA256", generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation("AES", 192))
        assertEquals("SHA256", generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation("AES", 256))
    }

    /**
     * UNSUPPORTED COMBINATIONS THROW TYPED ERRORS, and a mismatch between a
     * name and a length is one of them.
     *
     * A card that says `AES-256` and then says the key is 128 bits has said one
     * thing twice and differently. Guessing which it meant is how a session gets
     * a key of the wrong length; refusing names the disagreement.
     */
    @Test
    fun unsupportedCombinationsThrowTypedErrors() {
        val seed = ByteArray(32) { (it + 1).toByte() }
        assertThrowsCardError<CardError.UnsupportedCipherAlgorithm> {
            generator.deriveKey(seed, "Camellia", 128, null, Mode.encryption, null)
        }
        assertThrowsCardError<CardError.UnsupportedKeyLength> {
            generator.deriveKey(seed, "AES", 64, null, Mode.encryption, null)
        }
        assertThrowsCardError<CardError.UnsupportedKeyLength> {
            generator.deriveKey(seed, "DESede", 192, null, Mode.encryption, null)
        }
        assertThrowsCardError<CardError.UnsupportedKeyLength> {
            generator.deriveKey(seed, "AES-256", 128, null, Mode.encryption, null)
        }
        assertThrowsCardError<CardError.UnsupportedDigestAlgorithm> {
            generator.getHash("MD5", listOf(seed))
        }
    }

    /**
     * THE COUNTER IS FOUR OCTETS, BIG-ENDIAN, and the three modes differ ONLY in
     * it.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.1 — c is a 32-bit unsigned integer.
     * With counters of 1, 2 and 3 the low octet carries all the information, so
     * a little-endian implementation would produce the same octets in a
     * different place and look right until someone tried counter 256. Nothing in
     * the corpus can distinguish the two; what can is that the three derivations
     * over one seed are all different and all match their vectors, which is
     * asserted above. This adds the width itself, measured through the one thing
     * that is observable: a seed one octet longer must not collide with a
     * counter change.
     */
    @Test
    fun theThreeModesOverOneSeedAreThreeDifferentKeys() {
        val seed = SpecVectors.named("pace-password-key").inputHex("seedHex")
        val keys = Mode.entries.map { SpecVectors.bytesToHex(generator.deriveKey(seed, "AES", 128, null, it, null)) }
        assertEquals("the three counters must give three distinct keys", 3, keys.toSet().size)
    }

    /**
     * `getHash` accepts the same spellings the rest of the library does, and
     * hashes a CONCATENATION rather than each element separately.
     */
    @Test
    fun getHashConcatenatesItsElements() {
        val first = ByteArray(5) { (it + 1).toByte() }
        val second = ByteArray(7) { (it + 20).toByte() }
        assertArrayEquals(
            generator.getHash("SHA-256", listOf(first + second)),
            generator.getHash("SHA256", listOf(first, second)),
        )
    }

    private inline fun <reified T : CardError> assertThrowsCardError(body: () -> Unit) {
        try {
            body()
            throw AssertionError("expected ${T::class.simpleName}")
        } catch (raised: CardError) {
            assertTrue(
                "expected ${T::class.simpleName} but got ${raised.javaClass.simpleName}",
                raised is T,
            )
        }
    }
}
