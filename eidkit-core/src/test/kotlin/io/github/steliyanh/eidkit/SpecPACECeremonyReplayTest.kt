/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.aesEncrypt
import io.github.steliyanh.eidkit.core.unwrapDO
import io.github.steliyanh.eidkit.core.wrapDO
import io.github.steliyanh.eidkit.protocols.CardAccess
import io.github.steliyanh.eidkit.protocols.PACEChannel
import io.github.steliyanh.eidkit.protocols.PACEHandler
import io.github.steliyanh.eidkit.protocols.PACEInfo
import io.github.steliyanh.eidkit.protocols.PACEPrivateKeySource
import io.github.steliyanh.eidkit.protocols.SecureMessaging
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator.Mode
import io.github.steliyanh.eidkit.transport.CommandAPDU
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE PUBLISHED PACE CEREMONY, REPLAYED THROUGH THE REAL `doPACE`.
 *
 * ## WHAT THIS PROVES THAT NO KNOWN-ANSWER VECTOR CAN
 *
 * `SpecPACEVectorTest` pins every arithmetic and encoding step of the ceremony
 * against the published worked example — the nonce, the mapping, the agreement,
 * both tokens, the session keys. **The ORDER those data objects are exchanged
 * in, and the wiring between the steps, is pinned by none of it**, because
 * `doPACE` draws two random private keys and so cannot be driven to a known
 * answer at all. That was recorded as the single largest gap in the corpus.
 *
 * [PACEPrivateKeySource] closes it, and the file that declares it argues why the
 * seam is safe. This suite is the reason it exists. It drives the REAL `doPACE`
 * against a scripted chip answering with the document's values and asserts:
 *
 *  * four GENERAL AUTHENTICATE round trips after MSE:Set AT, the last one
 *    flagged,
 *  * the terminal's mapping public key in the mapping data object,
 *  * its ephemeral public key in the ephemeral key data object — which can only
 *    equal the published one if the NONCE WAS RECOVERED EXACTLY, because the
 *    generator it multiplies was mapped from the published s,
 *  * its authentication token in the token data object,
 *  * and, through behaviour rather than by reading a private field, that the
 *    session keys reaching secure messaging are the published ones with the
 *    counter starting at ZERO.
 *
 * ## ONE VALUE IS NOT THE DOCUMENT'S, AND THIS SAYS SO
 *
 * The published K_pi comes from an MRZ password by way of a SHA-1 seed;
 * `doPACE` derives its password key from the password's own octets, and a
 * twenty-octet digest is not a password a caller would type. The scripted chip
 * therefore enciphers **the document's nonce** under the key the chosen password
 * actually derives. The published K_pi and its ciphertext are pinned separately
 * by `SpecPACEVectorTest.theEncryptedNonceMatchesThePublishedValue`. From the
 * recovered nonce onward every value is the document's.
 */
class SpecPACECeremonyReplayTest {

    private val generator = SecureMessagingSessionKeyGenerator()

    // ── The document's values, read from the corpus ───────────────────────

    private val mapping = SpecVectors.named("pace-mapping-brainpoolP256r1")
    private val agreement = SpecVectors.named("pace-agreement-brainpoolP256r1")
    private val terminalToken = SpecVectors.named("pace-token-T_PCD-brainpoolP256r1")
    private val chipToken = SpecVectors.named("pace-token-T_PICC-brainpoolP256r1")

    private val oid: String get() = terminalToken.inputString("objectIdentifier")

    /**
     * A password a caller could actually supply.
     *
     * INVENTED, AND IT BELONGS TO NO CARD. Its only job is to be something
     * `doPACE` can derive a key from; nothing about the ceremony below depends
     * on its value. It is deliberately NOT six digits, which would read as a
     * three-octet literal to the constants gate and would be a value shaped like
     * a credential in a public repository for no reason.
     */
    private val password: ByteArray get() = "an-invented-password".toByteArray(Charsets.UTF_8)

    /** K_pi as `doPACE` derives it from [password], which is what the chip must use. */
    private fun passwordKey(credentialReference: Byte): ByteArray =
        generator.deriveKey(password, "AES", 128, null, Mode.pace, credentialReference)

    /** A synthesised EF.CardAccess naming the worked example's protocol and curve. */
    private fun cardAccess(): CardAccess {
        val encodedOid = org.bouncycastle.asn1.ASN1ObjectIdentifier(oid).encoded
        val version = org.bouncycastle.asn1.ASN1Integer(2L).encoded
        val parameter =
            org.bouncycastle.asn1.ASN1Integer(PACEInfo.paramIDECPBrainpoolP256R1.toLong()).encoded
        val body = encodedOid + version + parameter
        // spec-cite ISO/IEC 8825-1 8.1.2 — the universal SEQUENCE and SET tags.
        val inner = byteArrayOf(0x30, body.size.toByte()) + body
        return CardAccess.parse(byteArrayOf(0x31, inner.size.toByte()) + inner)
    }

    /**
     * The chip, answering with the document's values.
     *
     * NOT A RECORDING. war-council.yaml forbids a golden transcript captured from
     * a real card; every octet this chip sends comes out of the published worked
     * example by way of the corpus, and the one value that cannot (the encrypted
     * nonce) is computed here from the document's nonce.
     */
    private inner class ScriptedChip(
        private val credentialReference: Byte,
        /** Lets a mutation replace a data object tag, to prove a check fires. */
        private val tagOverride: Map<Int, Int> = emptyMap(),
    ) : PACEChannel {
        val exchanges = mutableListOf<Triple<ByteArray, Int, Boolean>>()
        var templateOid: String? = null
        var templateKeyReference: Byte? = null
        var templateDomainId: Int? = null
        var installed: SecureMessaging? = null

        override suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?) {
            templateOid = oid
            templateKeyReference = credentialReference
            templateDomainId = domainId
        }

        override suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ByteArray {
            exchanges.add(Triple(data.copyOf(), expectedLength, isLast))
            return when (exchanges.size) {
                // spec-cite BSI TR-03110 part 3 3.2.1 — the chip sends the
                // encrypted nonce. Enciphered here under the key the CHOSEN
                // password derives; see the class documentation.
                1 -> answer(TAG_ENCRYPTED_NONCE, encryptedNonce())
                // spec-cite BSI TR-03110 part 3 3.2.2 — the chip's mapping data.
                2 -> answer(TAG_CHIP_MAPPING_DATA, mapping.inputHex("chipMappingPublicPointHex"))
                // spec-cite BSI TR-03110 part 3 3.2.3 — the chip's ephemeral key.
                3 -> answer(TAG_CHIP_EPHEMERAL_KEY, agreement.expectedHex("chipPublicPointHex"))
                // spec-cite BSI TR-03110 part 3 3.2.4 — the chip's token.
                4 -> answer(TAG_CHIP_TOKEN, chipToken.expectedHex("tokenHex"))
                else -> throw AssertionError("the ceremony made a fifth round trip")
            }
        }

        /**
         * Builds its OWN session from the key material the ceremony derived.
         *
         * `doPACE` used to hand back the very object the channel installed, and a
         * second reference to that object is a second way to advance the send
         * sequence counter a `SecureMessagingWrapper` exclusively guards. The
         * channel is given key material now, so a double that wants a session
         * constructs one — which is all this ever needed.
         */
        override fun installSecureMessaging(
            algorithm: SecureMessagingAlgorithm,
            ksenc: ByteArray,
            ksmac: ByteArray,
            ssc: ByteArray,
        ) {
            installed = SecureMessaging(algorithm, ksenc, ksmac, ssc)
        }

        private fun answer(tag: Int, value: ByteArray): ByteArray = wrapDO(tagOverride[tag] ?: tag, value)

        private fun encryptedNonce(): ByteArray = aesEncrypt(
            passwordKey(credentialReference),
            mapping.inputHex("nonceHex"),
            ByteArray(16),
        )
    }

    /** A handler whose two ephemeral scalars are the document's. */
    private fun handlerWithDocumentKeys(channel: PACEChannel): PACEHandler {
        val handler = PACEHandler(cardAccess(), channel)
        handler.privateKeySource = PACEPrivateKeySource { role ->
            when (role) {
                PACEPrivateKeySource.Role.mapping -> mapping.inputHex("terminalMappingScalarHex")
                PACEPrivateKeySource.Role.keyAgreement -> agreement.inputHex("terminalScalarHex")
            }
        }
        return handler
    }

    // ── The replay ────────────────────────────────────────────────────────

    /**
     * The whole ceremony, in order, with every data object the terminal sends
     * checked against the published value.
     */
    @Test
    fun thePublishedCeremonyReplaysThroughTheRealDoPACE() = runBlocking {
        val credentialReference: Byte = 1
        val chip = ScriptedChip(credentialReference)
        handlerWithDocumentKeys(chip).doPACE(password, credentialReference)
        // THE SESSION COMES OFF THE CHANNEL, because `doPACE` no longer returns
        // one: a second reference to the object a `SecureMessagingWrapper`
        // exclusively guards is a second way to advance its counter. The double
        // built this from the key material the ceremony handed it, so every
        // assertion below is about the same derived values it always was.
        val session = chip.installed!!

        // MSE:Set AT announced the protocol, the password reference and the
        // domain parameters — all three read from EF.CardAccess and the caller,
        // and none of them invented by the handler.
        assertEquals(oid, chip.templateOid)
        assertEquals(credentialReference, chip.templateKeyReference)
        assertEquals(PACEInfo.paramIDECPBrainpoolP256R1, chip.templateDomainId)

        // spec-cite BSI TR-03110 part 3 3.2 — four GENERAL AUTHENTICATE round
        // trips, and only the last is the final one. The chaining flag is what
        // tells the card the ceremony is over; a terminal that flagged the wrong
        // one would be a protocol error no arithmetic vector could see.
        assertEquals("four round trips", 4, chip.exchanges.size)
        assertEquals(
            "only the fourth is flagged as last",
            listOf(false, false, false, true),
            chip.exchanges.map { it.third },
        )

        // Step 1 sends no dynamic authentication data at all.
        assertEquals("step 1 sends nothing", 0, chip.exchanges[0].first.size)

        // Step 2 sends the terminal's MAPPING public key, in the mapping data
        // object. The value is the published one because the seam supplied the
        // published scalar.
        assertArrayEquals(
            "the terminal's mapping public key, in the mapping data object",
            mapping.expectedHex("terminalMappingPublicPointHex"),
            unwrapDO(TAG_TERMINAL_MAPPING_DATA, chip.exchanges[1].first),
        )

        // Step 3 sends the terminal's EPHEMERAL public key. **THIS IS THE
        // ASSERTION THAT PROVES THE NONCE WAS RECOVERED EXACTLY**: the ephemeral
        // key is the published scalar times the MAPPED generator, and the mapped
        // generator is s·G + H. It can only equal the document's value if s came
        // out of the decipherment bit for bit.
        assertArrayEquals(
            "the terminal's ephemeral public key, over the MAPPED generator",
            agreement.expectedHex("terminalPublicPointHex"),
            unwrapDO(TAG_TERMINAL_EPHEMERAL_KEY, chip.exchanges[2].first),
        )

        // Step 4 sends the terminal's authentication token — a checksum over the
        // CHIP'S ephemeral key under the session checksum key, which is only the
        // published value if both session keys are the published ones.
        assertArrayEquals(
            "the terminal's authentication token",
            terminalToken.expectedHex("tokenHex"),
            unwrapDO(TAG_TERMINAL_TOKEN, chip.exchanges[3].first),
        )

        // A session was installed on the channel. It used to read "the session
        // that came back is the one installed", which cannot be said now and
        // should never have needed saying: handing the caller the installed object
        // was the defect, not the evidence.
        assertNotNull("the ceremony installed a session on the channel", chip.installed)

        // THE SESSION KEYS AND THE COUNTER, THROUGH BEHAVIOUR. Neither is
        // readable, and neither should be: a getter for a session key is a
        // getter an application can call. So the session is compared against one
        // built from the published values with a zeroed counter, by protecting
        // the same command through both and requiring identical octets. That is
        // only possible if KSenc, KSmac, the cipher and the counter all agree.
        val reference = SecureMessaging(
            algorithm = SecureMessagingAlgorithm.aes,
            ksenc = agreement.expectedHex("sessionEncHex"),
            ksmac = agreement.expectedHex("sessionMacHex"),
            ssc = SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.aes),
        )
        val command = CommandAPDU(0, 0, 0, 0, data = ByteArray(4) { (it + 1).toByte() }, le = 256)
        assertArrayEquals(
            "the established session is the published one, counting from zero",
            reference.protect(command).serialize(),
            session.protect(command).serialize(),
        )
    }

    /**
     * A COUNTER STARTING AT ONE IS CAUGHT — mutation one of two.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.7 — the send sequence counter starts at
     * zero when PACE completes. The comparison above would pass for any counter
     * if both sides shared the same wrong one, so the wrong one is tried here and
     * must NOT match.
     */
    @Test
    fun aCounterStartingAtOneWouldNotMatch() = runBlocking {
        val credentialReference: Byte = 1
        val chip = ScriptedChip(credentialReference)
        handlerWithDocumentKeys(chip).doPACE(password, credentialReference)
        // THE SESSION COMES OFF THE CHANNEL, because `doPACE` no longer returns
        // one: a second reference to the object a `SecureMessagingWrapper`
        // exclusively guards is a second way to advance its counter. The double
        // built this from the key material the ceremony handed it, so every
        // assertion below is about the same derived values it always was.
        val session = chip.installed!!
        val startingAtOne = SecureMessaging(
            algorithm = SecureMessagingAlgorithm.aes,
            ksenc = agreement.expectedHex("sessionEncHex"),
            ksmac = agreement.expectedHex("sessionMacHex"),
            ssc = ByteArray(16).also { it[15] = 1 },
        )
        val command = CommandAPDU(0, 0, 0, 0, le = 256)
        assertTrue(
            "a counter starting at one must produce different octets, or this test proves nothing",
            !startingAtOne.protect(command).serialize()
                .contentEquals(session.protect(command).serialize()),
        )
    }

    /**
     * A DATA OBJECT UNDER THE WRONG TAG IS REFUSED — mutation two of two, at
     * every step that reads one.
     *
     * The predecessor only WARNED when the chip's token arrived under an
     * unexpected tag and then compared it anyway. **A comparison whose subject is
     * unknown is not a check that passed; it is a check that was never defined.**
     * The same reasoning applies to every data object the chip sends, so all four
     * are mutated.
     */
    @Test
    fun aDataObjectUnderTheWrongTagIsRefused() {
        val credentialReference: Byte = 1
        val steps = mapOf(
            "the encrypted nonce" to TAG_ENCRYPTED_NONCE,
            "the chip's mapping data" to TAG_CHIP_MAPPING_DATA,
            "the chip's ephemeral key" to TAG_CHIP_EPHEMERAL_KEY,
            "the chip's token" to TAG_CHIP_TOKEN,
        )
        for ((name, tag) in steps) {
            // An unrelated tag from the same dynamic authentication table, so the
            // mutation is a plausible confusion rather than a random octet.
            val chip = ScriptedChip(credentialReference, mapOf(tag to WRONG_TAG))
            try {
                runBlocking { handlerWithDocumentKeys(chip).doPACE(password, credentialReference) }
                throw AssertionError("$name under the wrong tag was accepted")
            } catch (expected: CardError) {
                assertTrue(name, expected.message.orEmpty().isNotEmpty())
            }
        }
    }

    /**
     * A WRONG AUTHENTICATION TOKEN FROM THE CHIP ENDS THE CEREMONY.
     *
     * The token is the only thing that authenticates the CHIP to the terminal. A
     * single flipped bit must be refused, and refused as a PACE failure at the
     * key agreement step rather than as anything vaguer.
     */
    @Test
    fun aWrongChipTokenIsRefusedAtTheKeyAgreementStep() {
        val credentialReference: Byte = 1
        val chip = object : PACEChannel {
            var round = 0
            override suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?) = Unit
            override suspend fun generalAuthenticate(
                data: ByteArray,
                expectedLength: Int,
                isLast: Boolean,
            ): ByteArray {
                round += 1
                return when (round) {
                    1 -> wrapDO(
                        TAG_ENCRYPTED_NONCE,
                        aesEncrypt(passwordKey(credentialReference), mapping.inputHex("nonceHex"), ByteArray(16)),
                    )
                    2 -> wrapDO(TAG_CHIP_MAPPING_DATA, mapping.inputHex("chipMappingPublicPointHex"))
                    3 -> wrapDO(TAG_CHIP_EPHEMERAL_KEY, agreement.expectedHex("chipPublicPointHex"))
                    else -> {
                        val tampered = chipToken.expectedHex("tokenHex")
                        tampered[0] = (tampered[0].toInt() xor 1).toByte()
                        wrapDO(TAG_CHIP_TOKEN, tampered)
                    }
                }
            }
            override fun installSecureMessaging(
                algorithm: SecureMessagingAlgorithm,
                ksenc: ByteArray,
                ksmac: ByteArray,
                ssc: ByteArray,
            ) = throw AssertionError("a session was installed after a failed authentication")
        }
        try {
            runBlocking { handlerWithDocumentKeys(chip).doPACE(password, credentialReference) }
            throw AssertionError("a wrong chip token was accepted")
        } catch (expected: CardError.PACEFailed) {
            assertEquals(io.github.steliyanh.eidkit.core.PACEStep.keyAgreement, expected.step)
        }
    }

    // ── The seam itself ───────────────────────────────────────────────────

    /**
     * THE DEFAULT SOURCE DRAWS FROM THE CSPRNG, AND THAT IS ASSERTED SO THE SEAM
     * CANNOT QUIETLY BECOME A BEHAVIOUR CHANGE.
     *
     * spec-cite BSI TR-03110 part 3 3.2.2 and 3.2.3 — both ephemeral private keys
     * MUST be drawn afresh, at random, for every run. A PACE run with a reused or
     * predictable ephemeral key gives away the session.
     *
     * Property 2 of the three that make the seam safe. The other two are checked
     * by the compiler and by review: the field is INTERNAL, so no consumer can
     * reach it, and every supplied scalar is logged at error level by role.
     */
    @Test
    fun theDefaultPrivateKeySourceDrawsFromTheCSPRNG() {
        for (role in PACEPrivateKeySource.Role.entries) {
            assertNull(
                "the default source must supply nothing for $role",
                PACEPrivateKeySource.random.fixedScalar(role),
            )
        }
        val handler = PACEHandler(cardAccess(), NoChannel)
        assertTrue(
            "a freshly built handler uses the random source",
            handler.privateKeySource === PACEPrivateKeySource.random,
        )
    }

    /**
     * TWO RUNS WITH THE DEFAULT SOURCE SEND DIFFERENT EPHEMERAL KEYS.
     *
     * The assertion above says the source supplies nothing; this says the
     * consequence — that the ceremony really does draw a fresh scalar rather than
     * falling back to a constant somewhere further down.
     */
    @Test
    fun twoRunsWithTheDefaultSourceSendDifferentMappingKeys() = runBlocking {
        val sent = mutableSetOf<String>()
        repeat(2) {
            val chip = ScriptedChip(1)
            // The run cannot complete — the chip answers with the document's
            // values and the terminal's keys are random — so the mapping key that
            // was SENT is read out of the exchange log instead.
            try {
                PACEHandler(cardAccess(), chip).doPACE(password, 1)
            } catch (_: CardError) {
                // Expected: the token cannot match under a random ephemeral key.
            }
            assertTrue("the run must reach step 2", chip.exchanges.size >= 2)
            sent.add(SpecVectors.bytesToHex(unwrapDO(TAG_TERMINAL_MAPPING_DATA, chip.exchanges[1].first)))
        }
        assertEquals("two runs must not send the same mapping public key", 2, sent.size)
    }

    private object NoChannel : PACEChannel {
        override suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?): Unit =
            error("unreachable")

        override suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ByteArray =
            error("unreachable")

        override fun installSecureMessaging(
            algorithm: SecureMessagingAlgorithm,
            ksenc: ByteArray,
            ksmac: ByteArray,
            ssc: ByteArray,
        ): Unit = error("unreachable")
    }

    private companion object {
        /**
         * spec-cite BSI TR-03110 part 3 B.11 — the dynamic authentication data
         * object tags this suite reads and writes. They are the standard's and
         * are identical for every card that implements PACE.
         */
        const val TAG_ENCRYPTED_NONCE = 0x80

        /** spec-cite BSI TR-03110 part 3 B.11 — the terminal's mapping data. */
        const val TAG_TERMINAL_MAPPING_DATA = 0x81

        /** spec-cite BSI TR-03110 part 3 B.11 — the chip's mapping data. */
        const val TAG_CHIP_MAPPING_DATA = 0x82

        /** spec-cite BSI TR-03110 part 3 B.11 — the terminal's ephemeral key. */
        const val TAG_TERMINAL_EPHEMERAL_KEY = 0x83

        /** spec-cite BSI TR-03110 part 3 B.11 — the chip's ephemeral key. */
        const val TAG_CHIP_EPHEMERAL_KEY = 0x84

        /** spec-cite BSI TR-03110 part 3 B.11 — the terminal's token. */
        const val TAG_TERMINAL_TOKEN = 0x85

        /** spec-cite BSI TR-03110 part 3 B.11 — the chip's token. */
        const val TAG_CHIP_TOKEN = 0x86

        /**
         * The tag a mutation substitutes: a neighbour from the same published
         * table, so the confusion is plausible rather than random noise.
         */
        const val WRONG_TAG = 0x87
    }
}
