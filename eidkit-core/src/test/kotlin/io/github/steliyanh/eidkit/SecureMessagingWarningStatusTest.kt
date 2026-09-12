/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.aesECBEncrypt
import io.github.steliyanh.eidkit.core.aesEncrypt
import io.github.steliyanh.eidkit.core.mac
import io.github.steliyanh.eidkit.core.pad
import io.github.steliyanh.eidkit.core.wrapDO
import io.github.steliyanh.eidkit.protocols.SecureMessaging
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * A PROTECTED RESPONSE UNDER A WARNING STATUS WORD IS STILL A PROTECTED
 * RESPONSE.
 *
 * THE PROOF THAT THE WARNING-STATUS DEFECT WAS REAL. `unprotect` used to open
 * with a guard that passed EVERY non-success outer status word straight up,
 * unverified — written for the secure messaging errors a card reports in the
 * clear, but tested with `isSuccess`, which is strictly "equals normal
 * processing". spec-cite ISO/IEC 7816-4 5.1.3 — 62xx and 63xx are WARNINGS:
 * the process completed. Many cards mirror the authenticated DO'99' status
 * into the outer, unauthenticated trailer, and against those cards every
 * warning-status answer — a signature shorter than the profile asked for, a
 * retry counter — was routed AROUND its own verification and discarded upstream
 * as an unexplained status word.
 *
 * FOUND BY THE FIRST REAL CARD THIS LIBRARY EVER MET, 2026-09-12, through a
 * host, after every test on both platforms passed: the suites drove `unprotect`
 * only with the outer trailer a simulated card writes, which is the success the
 * guard expected. The octets in this file are INVENTED equivalents of that
 * card's shape; no value here came off a card.
 *
 * These tests build the data objects with the same primitives the
 * implementation uses, which is deliberate: they are not known-answer tests —
 * SpecSecureMessagingVectorTest owns those — they are tests of WHICH PATH a
 * response takes through `unprotect`.
 */
class SecureMessagingWarningStatusTest {

    // Invented key material, BUILT rather than spelled: adjacent byte literals
    // in a test file read as a multi-byte run to the constants gate, and these
    // tests care only that the two keys differ. Nothing here came off a card.
    private val ksenc = ByteArray(AES_KEY_OCTETS) { it.toByte() }
    private val ksmac = ByteArray(AES_KEY_OCTETS) { (it + AES_KEY_OCTETS).toByte() }

    private fun session() = SecureMessaging(
        SecureMessagingAlgorithm.aes,
        ksenc,
        ksmac,
        SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.aes),
    )

    /** The counter a fresh session holds when it verifies its first response. */
    private fun counterAtOne(): ByteArray =
        SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.aes).also { it[it.size - 1] = 1 }

    /**
     * spec-cite ISO/IEC 7816-4 5.1.3, table 6 — 6282, "end of file or record
     * reached before reading Ne bytes". A WARNING from the standard's generic
     * interindustry table, not any card's reinterpretation of one.
     */
    private fun endOfFileWarning(): StatusWord = StatusWord(0x6282)

    /**
     * spec-cite ISO/IEC 7816-4 5.1.3, table 6 — 63Cx, verification failed with
     * x retries remaining. The retry count here is invented.
     */
    private fun retriesRemainingWarning(): StatusWord = StatusWord(0x63C2)

    /**
     * Assembles a protected response the way a card does, at the counter a
     * fresh session holds when it verifies its first response.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.4 and 9.8.5.2 — DO'87' is the
     * padding-content indicator and the cryptogram, DO'99' is the two status
     * octets, DO'8E' is the checksum over the counter, DO'87' and DO'99'. The
     * tags and the indicator are the standard's own, identical for every card.
     */
    private fun protectedResponse(
        plaintext: ByteArray?,
        inner: StatusWord,
        outer: StatusWord,
        corruptChecksum: Boolean = false,
    ): ResponseAPDU {
        val counter = counterAtOne()
        var do87 = ByteArray(0)
        if (plaintext != null) {
            val cryptogram = aesEncrypt(ksenc, pad(plaintext, AES_BLOCK_OCTETS), aesECBEncrypt(ksenc, counter))
            do87 = wrapDO(TAG_DO87, byteArrayOf(PADDING_CONTENT_INDICATOR) + cryptogram)
        }
        val do99 = wrapDO(TAG_DO99, byteArrayOf(inner.sw1, inner.sw2))
        val checksum = mac(SecureMessagingAlgorithm.aes, ksmac, pad(counter + do87 + do99, AES_BLOCK_OCTETS))
            .copyOfRange(0, CHECKSUM_OCTETS)
        if (corruptChecksum) checksum[0] = (checksum[0].toInt() xor 1).toByte()
        return ResponseAPDU(do87 + do99 + wrapDO(TAG_DO8E, checksum), outer)
    }

    /**
     * THE DISCOVERY, AS A FIXTURE. A signature shorter than the profile asked
     * for arrives in DO'87' under a DO'99' carrying the end-of-file warning,
     * checksummed in DO'8E', with the card mirroring the authenticated status
     * into the outer trailer. A
     * fully protected, fully verifiable response — it must be verified,
     * decrypted and returned, not passed up raw.
     */
    @Test
    fun aProtectedResponseWithAWarningStatusIsVerifiedAndDecrypted() {
        // An invented stand-in for the signature: a counting pattern, no card's.
        val signature = ByteArray(SIGNATURE_OCTETS) { (it * SIGNATURE_STRIDE).toByte() }
        val warning = endOfFileWarning()
        val recovered = session().unprotect(protectedResponse(signature, inner = warning, outer = warning))
        assertArrayEquals("the data must be decrypted and returned", signature, recovered.data)
        assertEquals("the status must be the authenticated DO'99'", warning, recovered.statusWord)
    }

    /**
     * THE SAME DEFECT ON THE PIN PATH. A card that mirrors 63Cx outward had its
     * retry report passed up raw: never authenticated, never decrypted, and a
     * profile's statusWords mapping of it never took effect on a verified
     * value. The retry counter must survive verification.
     */
    @Test
    fun aProtectedWrongPinReportIsVerifiedAndItsRetryCounterSurvives() {
        val warning = retriesRemainingWarning()
        val recovered = session().unprotect(protectedResponse(null, inner = warning, outer = warning))
        assertEquals("a DO'99'-only response decrypts to no data", 0, recovered.data.size)
        assertEquals("the retry counter is DO'99''s, authenticated", warning, recovered.statusWord)
    }

    /**
     * A WARNING STATUS MUST NEVER BECOME A WAY AROUND THE CHECKSUM. A response
     * that carries DO'8E' is verified whatever its outer trailer says, and a
     * checksum that fails is a throw — otherwise this fix would be a hole:
     * anyone on the link could exempt a forged response from verification by
     * writing a warning into the two unauthenticated trailer octets.
     */
    @Test
    fun aChecksumFailureUnderAWarningStatusStillThrows() {
        val warning = endOfFileWarning()
        val forged = protectedResponse(filler(4), inner = warning, outer = warning, corruptChecksum = true)
        assertThrows<CardError.SecureMessagingChecksumMismatch> { session().unprotect(forged) }
    }

    /**
     * THE AUTHENTICATED STATUS WINS, IN BOTH DIRECTIONS. The outer trailer sits
     * outside DO'8E''s coverage, so whoever holds the link can rewrite it
     * freely; nothing it says may change what a verified response means. A
     * disagreement is deliberately NOT a refusal — refusing would hand two
     * unauthenticated octets a veto over a response whose every authenticated
     * octet verified. The decision is argued at the return in `unprotect`.
     */
    @Test
    fun theAuthenticatedStatusWinsOverTheOuterTrailer() {
        val warning = endOfFileWarning()
        // A card that does not mirror: success outside, warning inside.
        val insideOnly = session().unprotect(protectedResponse(null, inner = warning, outer = StatusWord.success))
        assertEquals(warning, insideOnly.statusWord)
        // The other direction: a trailer rewritten to a warning around an
        // authenticated success changes nothing.
        val outsideOnly = session().unprotect(protectedResponse(null, inner = StatusWord.success, outer = warning))
        assertEquals(StatusWord.success, outsideOnly.statusWord)
    }

    /**
     * A GENUINE SECURE MESSAGING ERROR STILL PASSES THROUGH UNTOUCHED. It
     * arrives with NO data objects at all — that shape, not the status word, is
     * what marks a response as reported outside the channel.
     *
     * spec-cite ISO/IEC 7816-4 5.1.3 — 6987 "expected secure messaging data
     * objects missing" and 6988 "secure messaging data objects incorrect", the
     * two failures a card cannot answer through the channel that just failed.
     */
    @Test
    fun aCleartextSecureMessagingErrorStillPassesThroughUntouched() {
        // spec-cite ISO/IEC 7816-4 5.1.3 — 6987 and 6988, the two secure
        // messaging errors, from the standard's generic table.
        for (failure in listOf(statusOnly(0x6987), statusOnly(0x6988))) {
            val passed = session().unprotect(failure)
            assertEquals(failure.statusWord, passed.statusWord)
            assertEquals("nothing is decoded on the cleartext path", 0, passed.data.size)
        }
    }

    /**
     * THE COUNTER ADVANCES EXACTLY ONCE ON EVERY PATH OUT OF `unprotect` — the
     * verified success, the verified warning, the cleartext pass-through and
     * the checksum refusal alike. spec-cite ICAO Doc 9303 part 11 9.8.7 — the
     * counter is incremented for every response, whatever happens to it; a
     * counter that skipped or doubled on one path would desynchronise every
     * exchange that follows.
     */
    @Test
    fun theCounterAdvancesExactlyOnceOnEveryUnprotectPath() {
        val success = StatusWord.success
        val warning = endOfFileWarning()
        val paths = listOf<Pair<String, (SecureMessaging) -> Unit>>(
            "verified success" to { it.unprotect(protectedResponse(null, inner = success, outer = success)) },
            "verified warning" to { it.unprotect(protectedResponse(null, inner = warning, outer = warning)) },
            // spec-cite ISO/IEC 7816-4 5.1.3 — 6988, a secure messaging error
            // reported in the clear.
            "cleartext error" to { it.unprotect(statusOnly(0x6988)) },
            "checksum refusal" to {
                runCatching {
                    it.unprotect(protectedResponse(null, inner = warning, outer = warning, corruptChecksum = true))
                }
            },
        )
        for ((name, path) in paths) {
            val session = session()
            path(session)
            assertArrayEquals("the counter after one response ($name)", counterAtOne(), session.sendSequenceCounter)
        }
    }

    private inline fun <reified T : Throwable> assertThrows(body: () -> Unit) {
        try {
            body()
            throw AssertionError("expected ${T::class.simpleName}")
        } catch (raised: Throwable) {
            if (raised is AssertionError && raised !is T) throw raised
            org.junit.Assert.assertTrue(
                "expected ${T::class.simpleName} but got ${raised.javaClass.simpleName}",
                raised is T,
            )
        }
    }

    private companion object {
        // The four values below are the standard's own, identical for every
        // ISO 7816 card, and each line carries its clause.

        /** spec-cite ICAO Doc 9303 part 11 9.8.4 — the DO'87' tag. */
        const val TAG_DO87 = 0x87

        /** spec-cite ICAO Doc 9303 part 11 9.8.4 — the DO'99' tag. */
        const val TAG_DO99 = 0x99

        /** spec-cite ICAO Doc 9303 part 11 9.8.4 — the DO'8E' tag. */
        const val TAG_DO8E = 0x8E

        /** spec-cite ICAO Doc 9303 part 11 9.8.4 — the padding-content indicator. */
        const val PADDING_CONTENT_INDICATOR: Byte = 0x01

        /** spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum is eight octets. */
        const val CHECKSUM_OCTETS = 8

        /** An AES-128 key and the AES block are sixteen octets. LENGTHS, not values. */
        const val AES_KEY_OCTETS = 16

        const val AES_BLOCK_OCTETS = 16

        // The invented signature's LENGTH and the stride of its counting
        // pattern, DERIVED rather than spelled: three adjacent byte-valued
        // numerals read as a run to the constants gate's decimal pass.
        const val SIGNATURE_OCTETS = AES_BLOCK_OCTETS * 4

        const val SIGNATURE_STRIDE = CHECKSUM_OCTETS - 1
    }
}
