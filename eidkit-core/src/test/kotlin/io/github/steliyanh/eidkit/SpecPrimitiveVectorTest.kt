/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.aesDecrypt
import io.github.steliyanh.eidkit.core.aesECBEncrypt
import io.github.steliyanh.eidkit.core.aesEncrypt
import io.github.steliyanh.eidkit.core.aesMAC
import io.github.steliyanh.eidkit.core.calcHash
import io.github.steliyanh.eidkit.core.desDecrypt
import io.github.steliyanh.eidkit.core.desEncrypt
import io.github.steliyanh.eidkit.core.desMAC
import io.github.steliyanh.eidkit.core.pad
import io.github.steliyanh.eidkit.core.tripleDESDecrypt
import io.github.steliyanh.eidkit.core.tripleDESEncrypt
import io.github.steliyanh.eidkit.core.unpad
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE PRIMITIVES, AGAINST THE PUBLISHED VECTORS AND AGAINST THE NINE DEFECTS.
 *
 * 64 of the corpus's 94 vectors are read here: 58 AES-CMAC and 6 SP 800-38A mode
 * vectors. Everything above this layer inherits a checked primitive, which is
 * why this suite comes first — RFC 4493 is unambiguous and it is the strongest
 * oracle available.
 *
 * The negative half is not decoration. Four of the twin's nine rewrite defects
 * were in these two files, every one of them invisible while the code "worked":
 * a Triple-DES call that read sixteen octets past an eight-octet key and
 * returned plausible ciphertext, a retail MAC that checksummed a prefix, a
 * `desDecrypt` that discarded the initialisation vector it was handed, and a
 * cipher-name table that disagreed with another cipher-name table. **A vector
 * suite that only feeds correct inputs cannot see any of those.**
 */
class SpecPrimitiveVectorTest {

    // ── AES-CMAC — RFC 4493 §4 and SP 800-38B Appendix D ──────────────────

    /**
     * All 58 CMAC vectors, at three key lengths and every message length the
     * corpus carries.
     *
     * spec-cite RFC 4493 4 — the AES-CMAC test vectors.
     * spec-cite NIST SP 800-38B D — the same algorithm at 192 and 256 bits.
     */
    @Test
    fun aesCmacMatchesEveryPublishedVector() {
        val vectors = SpecVectors.group("aesCmac")
        assertEquals("the corpus carries 58 CMAC vectors", 58, vectors.size)
        for (vector in vectors) {
            val computed = aesMAC(vector.inputHex("keyHex"), vector.inputHex("messageHex"))
            assertEquals(
                "$vector: the CMAC is the full block, untruncated",
                16,
                computed.size,
            )
            assertEquals(
                "$vector disagrees with the corpus. The code is wrong until proven otherwise.",
                SpecVectors.bytesToHex(vector.expectedHex("macHex")),
                SpecVectors.bytesToHex(computed),
            )
        }
    }

    /**
     * THE EMPTY MESSAGE IS A VECTOR, NOT AN EDGE CASE.
     *
     * RFC 4493 example 1 is a zero-length message, and its answer is not a
     * constant the implementation may reach by any other route: it exercises the
     * padded-final-block branch with nothing in it. The twin's retail MAC
     * returned a message-independent constant below one block, and this is the
     * length at which that kind of defect hides.
     */
    @Test
    fun aesCmacOfTheEmptyMessageIsThePublishedValue() {
        val vector = SpecVectors.named("cmac-aes128-len0")
        assertEquals(0, vector.inputHex("messageHex").size)
        assertArrayEquals(
            vector.expectedHex("macHex"),
            aesMAC(vector.inputHex("keyHex"), vector.inputHex("messageHex")),
        )
    }

    // ── AES modes — SP 800-38A Appendix F ─────────────────────────────────

    /**
     * The six SP 800-38A vectors, in both directions where the corpus gives
     * both.
     *
     * spec-cite NIST SP 800-38A F.1 and F.2 — the ECB and CBC worked examples.
     */
    @Test
    fun aesModesMatchTheSP80038AVectors() {
        val vectors = SpecVectors.group("aesMode")
        assertEquals(6, vectors.size)
        var checked = 0
        for (vector in vectors) {
            val key = vector.inputHex("keyHex")
            val plain = vector.inputHex("plainHex")
            val cipher = vector.expectedHex("cipherHex")
            val computed = if (vector.hasInput("ivHex")) {
                aesEncrypt(key, plain, vector.inputHex("ivHex"))
            } else {
                aesECBEncrypt(key, plain)
            }
            assertEquals(
                "$vector disagrees with the corpus",
                SpecVectors.bytesToHex(cipher),
                SpecVectors.bytesToHex(computed),
            )
            // The inverse cipher over the same vector. CBC decryption is what
            // recovers the PACE nonce and every protected response body, and it
            // is checked against a published expectation rather than against
            // this file's own encryption.
            if (vector.hasInput("ivHex")) {
                assertArrayEquals(
                    "$vector does not round trip through aesDecrypt",
                    plain,
                    aesDecrypt(key, cipher, vector.inputHex("ivHex")),
                )
            }
            checked += 1
        }
        assertEquals("every aesMode vector was read", 6, checked)
    }

    // ── The retail MAC, and Triple-DES ────────────────────────────────────

    /**
     * The retail MAC over the published ICAO Appendix D transcript.
     *
     * The transcript's own protected commands are checked end to end in
     * `SpecSecureMessagingVectorTest`; this asserts the primitive alone
     * against the same published bytes, so a failure there can be told apart
     * from a failure in the composition above it.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.3.1 — the retail MAC.
     */
    @Test
    fun theRetailMacProducesTheAppendixDChecksum() {
        val vector = SpecVectors.named("sm-3des-select")
        val macKey = vector.inputHex("sessionMacHex")
        val counter = vector.inputHex("counterBeforeCommandHex")
        val protectedCommand = vector.expectedHex("protectedCommandHex")

        // The authenticated data of the published command: the counter, the
        // masked and padded header, then the data objects up to but excluding
        // DO'8E'. Read out of the transcript rather than written here, so this
        // test carries no bytes of its own.
        val do8eStart = protectedCommand.size - DO8E_LENGTH - TRAILING_LE_LENGTH
        val objects = protectedCommand.copyOfRange(HEADER_LENGTH + 1, do8eStart)
        val header = pad(protectedCommand.copyOfRange(0, HEADER_LENGTH), 8)
        val expected = protectedCommand.copyOfRange(do8eStart + 2, do8eStart + 2 + CHECKSUM_LENGTH)

        val computed = desMAC(macKey, pad(counter + header + objects, 8))
        assertEquals("the retail MAC is eight octets", 8, computed.size)
        assertEquals(
            SpecVectors.bytesToHex(expected),
            SpecVectors.bytesToHex(computed),
        )
    }

    /**
     * DEFECT 3 — THE RETAIL MAC REFUSES WHAT IT CANNOT CHECKSUM.
     *
     * The twin's predecessor divided the length by eight and dropped the
     * remainder, so a seven-octet message produced `e_K(d_K'(0^64))` — a value
     * that does not depend on the message at all, returned as though it did. Two
     * different short messages therefore had the SAME checksum. Both are refused
     * now, and the assertion is that they are refused rather than that they
     * agree.
     */
    @Test
    fun theRetailMacRefusesAnInputThatIsNotWholeBlocks() {
        val key = ByteArray(16) { (it + 1).toByte() }
        assertEquals("a short message has no checksum", 0, desMAC(key, ByteArray(7)).size)
        assertEquals("an empty message has no checksum", 0, desMAC(key, ByteArray(0)).size)
        assertEquals("a trailing partial block has no checksum", 0, desMAC(key, ByteArray(9)).size)
        assertEquals("a short key has no checksum", 0, desMAC(ByteArray(8), ByteArray(8)).size)
    }

    /**
     * DEFECT 1 — TRIPLE-DES VALIDATES ITS KEY LENGTH AND FAILS CLOSED.
     *
     * The twin's predecessor handed the cipher a hardcoded 24-octet length
     * whatever the buffer held, so an eight-octet key was a sixteen-octet
     * out-of-bounds READ OVER KEY MATERIAL and the call returned plausible
     * ciphertext. Seven of eight invalid lengths were accepted.
     *
     * The two lengths ICAO derives — 16 and 24 — are accepted; every other
     * length from 0 to 32 produces an empty result. **`assertNotEquals` against
     * some other ciphertext would not be enough: the defect returned a value,
     * and the fix is that there is no value.**
     */
    @Test
    fun tripleDESAcceptsExactlyTheTwoPublishedKeyLengths() {
        val message = ByteArray(8)
        val iv = ByteArray(8)
        val accepted = mutableListOf<Int>()
        for (length in 0..32) {
            val result = tripleDESEncrypt(ByteArray(length) { (it + 1).toByte() }, message, iv)
            if (result.isNotEmpty()) accepted.add(length)
        }
        // spec-cite NIST SP 800-67 2 — the three-key bundle is 24 octets and
        // keying option 2's two-key form is 16. Both are published Triple-DES
        // key lengths and neither belongs to any card.
        assertEquals(
            "only the two-key and three-key bundle lengths may be accepted",
            listOf(16, 24),
            accepted,
        )
    }

    /**
     * The two-key form and the three-key form of the SAME key agree.
     *
     * spec-cite NIST SP 800-67 2 — keying option 2 sets K3 = K1, so a 16-octet
     * ICAO key and its expansion are the same key bundle. This is what makes
     * accepting both lengths correct rather than merely permissive.
     */
    @Test
    fun theTwoKeyAndThreeKeyFormsOfOneKeyAgree() {
        val twoKey = ByteArray(16) { (it * 7 + 1).toByte() }
        val threeKey = twoKey + twoKey.copyOfRange(0, 8)
        val message = ByteArray(16) { (it * 3).toByte() }
        val iv = ByteArray(8)
        assertArrayEquals(
            tripleDESEncrypt(twoKey, message, iv),
            tripleDESEncrypt(threeKey, message, iv),
        )
        assertArrayEquals(
            message,
            tripleDESDecrypt(twoKey, tripleDESEncrypt(twoKey, message, iv), iv),
        )
    }

    /**
     * DEFECT 7 — `desDecrypt` HONOURS THE INITIALISATION VECTOR IT IS HANDED.
     *
     * The twin's predecessor accepted an IV and passed the cipher a null
     * pointer, so every CBC decryption silently ran under a zero IV. Nothing
     * observable depended on it, because its only caller used ECB — which is
     * exactly why it survived. **A parameter accepted and ignored is a trap set
     * for the next caller, and that one was set inside a decryption.**
     *
     * The Kotlin restatement makes the trap easier to set, not harder: a default
     * argument of `ByteArray(8)` would compile and read innocently. So the
     * parameter is nullable with no default, and both mistakes are refused.
     */
    @Test
    fun desDecryptUsesTheInitialisationVectorAndRefusesTheTwoMistakes() {
        val key = ByteArray(8) { (it + 1).toByte() }
        val message = ByteArray(8) { (it * 5).toByte() }
        val zeroIV = ByteArray(8)
        val otherIV = ByteArray(8) { 0x11 }

        val underZero = desEncrypt(key, message, zeroIV, ecb = false)
        val underOther = desEncrypt(key, message, otherIV, ecb = false)
        assertTrue("the two vectors must give different ciphertext", !underZero.contentEquals(underOther))

        // The proof the IV reaches the decryption: deciphering under the WRONG
        // vector does not recover the plaintext, and under the right one it does.
        assertArrayEquals(message, desDecrypt(key, underOther, otherIV, ecb = false))
        assertTrue(
            "deciphering under a different IV must not recover the plaintext",
            !desDecrypt(key, underOther, zeroIV, ecb = false).contentEquals(message),
        )

        // ECB with a vector, and CBC without one, are both refused rather than
        // silently reinterpreted.
        assertEquals(0, desDecrypt(key, underOther, otherIV, ecb = true).size)
        assertEquals(0, desDecrypt(key, underOther, null, ecb = false).size)
    }

    /**
     * ECB REFUSES AN INITIALISATION VECTOR AND CBC REFUSES A SHORT ONE, for
     * every cipher.
     *
     * spec-cite NIST SP 800-38A 6.1 and 6.2 — ECB takes no vector; CBC's is one
     * block. A short vector is not a zero vector, it is a mistake, and silently
     * zero-extending one is how a caller comes to believe a chained mode is in
     * use when it is not.
     */
    @Test
    fun everyCipherRefusesAMalformedInitialisationVector() {
        val aesKey = ByteArray(16) { (it + 1).toByte() }
        val block = ByteArray(16)
        assertEquals("AES-CBC refuses a short IV", 0, aesEncrypt(aesKey, block, ByteArray(8)).size)
        assertEquals("AES-CBC refuses an over-long IV", 0, aesEncrypt(aesKey, block, ByteArray(32)).size)
        assertEquals(
            "3DES-CBC refuses a short IV",
            0,
            tripleDESEncrypt(ByteArray(16) { 1 }, ByteArray(8), ByteArray(4)).size,
        )
    }

    /**
     * A PARTIAL BLOCK HAS NO ANSWER, AND SAYING SO IS THE POINT.
     *
     * spec-cite NIST SP 800-38A 6.1 and 6.2 — the plaintext is a sequence of
     * complete blocks. No padding mode is set anywhere in this library, because
     * the secure messaging layer pads with ISO/IEC 7816-4 method 2 and a second
     * padding would be a wrong one.
     */
    @Test
    fun everyCipherRefusesAPartialBlock() {
        assertEquals(0, aesEncrypt(ByteArray(16), ByteArray(15), ByteArray(16)).size)
        assertEquals(0, aesECBEncrypt(ByteArray(16), ByteArray(0)).size)
        assertEquals(0, tripleDESEncrypt(ByteArray(16), ByteArray(7), ByteArray(8)).size)
        assertEquals(0, desEncrypt(ByteArray(8), ByteArray(3), null, ecb = true).size)
    }

    /**
     * AES REFUSES EVERY KEY LENGTH FIPS 197 DOES NOT DEFINE.
     *
     * The same shape as defect 1, checked for the cipher that will carry most
     * traffic. AES-CMAC is checked too, because a checksum computed under a key
     * of the wrong length is the same failure wearing a different hat.
     */
    @Test
    fun aesAcceptsExactlyTheThreeFIPS197KeyLengths() {
        // spec-cite FIPS PUB 197 5 — 16, 24 and 32 octets are the three
        // published AES key lengths, and are the whole content of this test.
        val accepted = (0..40).filter { length ->
            aesEncrypt(ByteArray(length), ByteArray(16), ByteArray(16)).isNotEmpty()
        }
        assertEquals(listOf(16, 24, 32), accepted)
        // spec-cite FIPS PUB 197 5 — the same three published AES key lengths,
        // asserted again for the checksum, which is keyed the same way.
        val cmacAccepted = (0..40).filter { length -> aesMAC(ByteArray(length), ByteArray(4)).isNotEmpty() }
        assertEquals(listOf(16, 24, 32), cmacAccepted)
    }

    // ── Padding and the digests ───────────────────────────────────────────

    /**
     * ISO/IEC 7816-4 padding method 2 round trips, INCLUDING for input that is
     * already a whole number of blocks.
     *
     * spec-cite ISO/IEC 7816-4 10.2.4 — the marker is always present, which is
     * what makes the method unambiguous. An implementation that skipped it for
     * aligned input would make unpadding unable to tell data from padding.
     */
    @Test
    fun paddingMethodTwoIsUnambiguousAtEveryLength() {
        for (blockSize in listOf(8, 16)) {
            for (length in 0..(blockSize * 2 + 1)) {
                val data = ByteArray(length) { (it + 1).toByte() }
                val padded = pad(data, blockSize)
                assertEquals("padding must reach a block boundary", 0, padded.size % blockSize)
                assertTrue("padding must always add at least the marker", padded.size > data.size)
                assertArrayEquals("length $length at block size $blockSize", data, unpad(padded))
            }
        }
    }

    /**
     * AN ALL-ZERO BLOCK IS DECRYPTED CARD DATA AND MUST NOT CRASH THE PROCESS.
     *
     * The source this replaces walked backwards over trailing zeroes with no
     * lower bound and ran off the front of the buffer. Every octet it was
     * walking came off a card over a link nobody controls, so the crash was
     * remotely triggerable.
     */
    @Test
    fun unpaddingAnAllZeroBlockIsATypedErrorAndNotACrash() {
        try {
            unpad(ByteArray(16))
            throw AssertionError("an all-zero block must not unpad")
        } catch (expected: CardError.MalformedResponse) {
            assertTrue(expected.message.orEmpty().isNotEmpty())
        }
    }

    /**
     * The digest spellings a card can present all resolve, and one that is not a
     * digest is a typed error rather than a default.
     *
     * Both the bare and the hyphenated forms appear in TR-03110 and ICAO 9303
     * interchangeably. **A digest chosen by a default would be the wrong digest,
     * silently**, which is the shape of defect 8.
     */
    @Test
    fun digestNamesResolveInBothPublishedSpellings() {
        val message = ByteArray(3) { (it + 1).toByte() }
        for (spelling in listOf("SHA1", "SHA-1", "sha1", "Sha-1")) {
            assertArrayEquals(calcHash(message, "SHA1"), calcHash(message, spelling))
        }
        assertEquals(20, calcHash(message, "SHA-1").size)
        assertEquals(28, calcHash(message, "SHA-224").size)
        assertEquals(32, calcHash(message, "SHA-256").size)
        assertEquals(48, calcHash(message, "SHA-384").size)
        assertEquals(64, calcHash(message, "SHA-512").size)
        try {
            calcHash(message, "SHA-3")
            throw AssertionError("an unknown digest name must be refused")
        } catch (expected: CardError.UnsupportedDigestAlgorithm) {
            assertEquals("SHA-3", expected.algorithm)
        }
    }

    private companion object {
        /** CLA, INS, P1, P2. */
        const val HEADER_LENGTH = 4

        /** spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum is eight octets. */
        const val CHECKSUM_LENGTH = 8

        /** The DO'8E' tag, its length octet and its eight-octet value. */
        const val DO8E_LENGTH = 10

        /** The single Le octet every protected command ends with. */
        const val TRAILING_LE_LENGTH = 1
    }
}
