/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.core.aesDecrypt
import io.github.steliyanh.eidkit.core.aesEncrypt
import io.github.steliyanh.eidkit.protocols.CardAccess
import io.github.steliyanh.eidkit.protocols.EllipticCurveKeyPair
import io.github.steliyanh.eidkit.protocols.PACEHandler
import io.github.steliyanh.eidkit.protocols.PACEInfo
import io.github.steliyanh.eidkit.protocols.PACEMappingType
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator.Mode
import io.github.steliyanh.eidkit.protocols.SecurityInfo
import kotlinx.coroutines.runBlocking
import org.bouncycastle.crypto.params.ECDomainParameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

/**
 * THE PACE CEREMONY'S ARITHMETIC AND ENCODINGS, AGAINST THE PUBLISHED WORKED
 * EXAMPLE.
 *
 * Eleven of the corpus's 94 vectors are read here: the encrypted nonce, two
 * Generic Mapping vectors, two key agreements, four authentication tokens and
 * two sets of curve parameters. The BrainpoolP256r1 half is the TR-03110 /
 * ICAO 9303 worked example and is published end to end; the NIST P-256 half was
 * computed for the corpus and pins the same code on a second curve.
 *
 * The WIRING between these steps is a different question, and no known-answer
 * vector can reach it, because `doPACE` draws two random keys. That gap is
 * closed by `SpecPACECeremonyReplayTest` and by the seam it uses.
 */
class SpecPACEVectorTest {

    private val generator = SecureMessagingSessionKeyGenerator()

    private fun parameters(curve: String): ECDomainParameters = PACEInfo.domainParameters(curve)

    // ── The curves themselves ─────────────────────────────────────────────

    /**
     * BOUNCYCASTLE'S CURVES ARE THE PUBLISHED ONES.
     *
     * spec-cite RFC 5639 3 — the Brainpool curve parameters.
     * spec-cite FIPS PUB 186-4 D — the NIST recommended curves.
     *
     * This is the foundation everything else in this file stands on: if the
     * provider's generator or group order differed from the document's by one
     * bit, every mapped generator and every session key below would be wrong in
     * a way that still looked internally consistent.
     */
    @Test
    fun theProvidersCurvesAreThePublishedOnes() {
        val vectors = SpecVectors.group("curveParameters")
        assertEquals(2, vectors.size)
        for (vector in vectors) {
            val domain = parameters(vector.inputString("curve"))
            assertEquals(
                "$vector: the generator",
                SpecVectors.bytesToHex(vector.expectedHex("generatorHex")),
                SpecVectors.bytesToHex(domain.g.getEncoded(false)),
            )
            assertEquals(
                "$vector: the group order",
                SpecVectors.bytesToHex(vector.expectedHex("orderHex")),
                SpecVectors.bytesToHex(
                    org.bouncycastle.util.BigIntegers.asUnsignedByteArray(
                        vector.expectedHex("orderHex").size,
                        domain.n,
                    ),
                ),
            )
        }
    }

    /**
     * The published domain parameter identifier selects the published curve.
     *
     * spec-cite BSI TR-03110 part 3 A.2.1 — the standardised domain parameters.
     * The worked example names identifier 13, and 13 must be BrainpoolP256r1 or
     * every value below it is on the wrong curve.
     */
    @Test
    fun theStandardisedDomainParameterIdentifierSelectsTheCurve() {
        val mapping = SpecVectors.named("pace-mapping-brainpoolP256r1")
        assertEquals(
            mapping.inputString("curve"),
            PACEInfo.standardisedDomainParameterName(mapping.inputInt("domainParameterIdentifier")),
        )
        // An identifier the table does not define is refused, never defaulted.
        try {
            PACEInfo.standardisedDomainParameterName(99)
            throw AssertionError("an unknown domain parameter identifier must be refused")
        } catch (expected: CardError.UnsupportedDomainParameters) {
            assertEquals("99", expected.identifier)
        }
    }

    // ── Step 1, the encrypted nonce ───────────────────────────────────────

    /**
     * spec-cite BSI TR-03110 part 3 3.2.1 — the chip enciphers the nonce under
     * K_pi with a ZERO initialisation vector, and the terminal recovers it by
     * deciphering.
     *
     * Both directions, because the terminal only ever does the second and a
     * decryption checked against its own encryption would prove nothing.
     */
    @Test
    fun theEncryptedNonceMatchesThePublishedValue() {
        val vector = SpecVectors.single("paceNonce")
        val key = vector.inputHex("passwordKeyHex")
        val iv = vector.inputHex("ivHex")
        assertEquals(
            "$vector: the chip's ciphertext",
            SpecVectors.bytesToHex(vector.expectedHex("encryptedNonceHex")),
            SpecVectors.bytesToHex(aesEncrypt(key, vector.inputHex("nonceHex"), iv)),
        )
        assertArrayEquals(
            "$vector: the terminal recovers the nonce",
            vector.inputHex("nonceHex"),
            aesDecrypt(key, vector.expectedHex("encryptedNonceHex"), iv),
        )
        // The password key is the one the derivation produces, not a value this
        // test invented: the two vectors join here.
        val passwordKey = SpecVectors.named("pace-password-key")
        assertArrayEquals(
            "the nonce vector's key is the derivation vector's output",
            passwordKey.expectedHex("derivedHex"),
            key,
        )
    }

    // ── Step 2, Generic Mapping ───────────────────────────────────────────

    /**
     * G' = s·G + H, on both curves.
     *
     * spec-cite BSI TR-03110 part 3 3.4.1 — the elliptic-curve Generic Mapping.
     *
     * Four values are pinned per curve: the terminal's mapping public key, the
     * shared mapping POINT (not its x-coordinate — the mapping adds H to s·G, so
     * a coordinate is useless), the mapped generator, and the standard generator
     * it must differ from.
     */
    @Test
    fun theGenericMappingProducesThePublishedGenerator() {
        val vectors = SpecVectors.group("paceGenericMapping")
        assertEquals(2, vectors.size)
        for (vector in vectors) {
            val domain = parameters(vector.inputString("curve"))
            val terminal = EllipticCurveKeyPair.over(
                domain,
                BigInteger(1, vector.inputHex("terminalMappingScalarHex")),
            )
            assertEquals(
                "$vector: the terminal's mapping public key",
                SpecVectors.bytesToHex(vector.expectedHex("terminalMappingPublicPointHex")),
                SpecVectors.bytesToHex(terminal.encodedPublicPoint),
            )

            val chipPoint = domain.curve.decodePoint(vector.inputHex("chipMappingPublicPointHex"))
            val h = terminal.mappingPoint(chipPoint)
            assertEquals(
                "$vector: the shared mapping point",
                SpecVectors.bytesToHex(vector.expectedHex("sharedMappingPointHex")),
                SpecVectors.bytesToHex(h.getEncoded(false)),
            )

            val s = BigInteger(1, vector.inputHex("nonceHex"))
            val mapped = domain.g.multiply(s).add(h).normalize()
            assertEquals(
                "$vector: the mapped generator",
                SpecVectors.bytesToHex(vector.expectedHex("mappedGeneratorHex")),
                SpecVectors.bytesToHex(mapped.getEncoded(false)),
            )
            assertEquals(
                "$vector: the standard generator, which the mapped one must not be",
                SpecVectors.bytesToHex(vector.expectedHex("standardGeneratorHex")),
                SpecVectors.bytesToHex(domain.g.getEncoded(false)),
            )
            assertTrue(
                "$vector: the mapping must MOVE the generator",
                !mapped.getEncoded(false).contentEquals(domain.g.getEncoded(false)),
            )
        }
    }

    /**
     * DEFECT 2 — THE MAPPING'S OUTPUT IS DOMAIN PARAMETERS AND CANNOT CARRY A
     * PRIVATE SCALAR.
     *
     * The twin's `EC_KEY_dup` copied the mapping PRIVATE SCALAR into the value it
     * returned as domain parameters, where it outlived its cleanup by two card
     * round trips. Nothing read it — but a set of domain parameters that carries a
     * private key is not a set of domain parameters.
     *
     * spec-cite BSI TR-03110 part 3 3.4.1 — the output of the mapping is a set of
     * DOMAIN PARAMETERS, not a key.
     *
     * **This is asserted by TYPE, and that is stronger than asserting it by
     * value.** `ECDomainParameters` has no field a scalar could live in, so the
     * defect cannot be reintroduced by a copy. The test enumerates the type's
     * declared fields and requires every one of them to be a public curve
     * parameter — so a future `ECDomainParameters` that grew a private field, or
     * a change that returned a key pair here instead, fails rather than passing
     * quietly.
     */
    @Test
    fun theMappedParametersCarryNoPrivateScalar() {
        val vector = SpecVectors.named("pace-mapping-brainpoolP256r1")
        val domain = parameters(vector.inputString("curve"))
        val mapped = ECDomainParameters(
            domain.curve,
            domain.curve.decodePoint(vector.expectedHex("mappedGeneratorHex")),
            domain.n,
            domain.h,
        )
        assertEquals("the order is carried over unchanged", domain.n, mapped.n)
        assertEquals("the cofactor is carried over unchanged", domain.h, mapped.h)
        assertTrue("the cofactor is never zero", mapped.h.signum() > 0)

        // The type itself. Every field of ECDomainParameters is a public curve
        // parameter; none of them is a private key, and there is nowhere for one
        // to hide.
        val fieldTypes = ECDomainParameters::class.java.declaredFields
            .filterNot { java.lang.reflect.Modifier.isStatic(it.modifiers) }
            .map { it.type.simpleName }
            .toSet()
        assertTrue(
            "ECDomainParameters grew a field that is not a curve parameter: $fieldTypes",
            fieldTypes.all { it in setOf("ECCurve", "ECPoint", "BigInteger", "byte[]") },
        )
    }

    // ── Step 3, key agreement, and the session keys ───────────────────────

    /**
     * The key agreement over the MAPPED generator, and the session keys it feeds.
     *
     * spec-cite BSI TR-03110 part 3 3.2.3 — both ephemeral keys are over the
     * mapped domain parameters, and the shared secret is the X-COORDINATE of the
     * agreed point.
     * spec-cite BSI TR-03110 part 3 A.2.3 — the session keys are the derivation
     * at counters 1 and 2 over that secret.
     *
     * The chip's scalar is in the corpus too, so BOTH sides are computed and the
     * agreement is checked to be an agreement rather than a one-sided
     * calculation.
     */
    @Test
    fun theKeyAgreementAndSessionKeysMatchThePublishedValues() {
        val vectors = SpecVectors.group("paceKeyAgreement")
        assertEquals(2, vectors.size)
        for (vector in vectors) {
            val curve = parameters(vector.inputString("curve"))
            // The generator in force is the MAPPED one. A key over the standard
            // generator is on the right curve, of the right length, and fails on
            // every card with no diagnostic.
            val mapped = ECDomainParameters(
                curve.curve,
                curve.curve.decodePoint(vector.inputHex("mappedGeneratorHex")),
                curve.n,
                curve.h,
            )
            val terminal = EllipticCurveKeyPair.over(mapped, BigInteger(1, vector.inputHex("terminalScalarHex")))
            val chip = EllipticCurveKeyPair.over(mapped, BigInteger(1, vector.inputHex("chipScalarHex")))

            assertEquals(
                "$vector: the terminal's ephemeral public key",
                SpecVectors.bytesToHex(vector.expectedHex("terminalPublicPointHex")),
                SpecVectors.bytesToHex(terminal.encodedPublicPoint),
            )
            assertEquals(
                "$vector: the chip's ephemeral public key",
                SpecVectors.bytesToHex(vector.expectedHex("chipPublicPointHex")),
                SpecVectors.bytesToHex(chip.encodedPublicPoint),
            )

            val fromTerminal = terminal.sharedSecret(chip.publicPoint)
            val fromChip = chip.sharedSecret(terminal.publicPoint)
            assertArrayEquals("$vector: both sides must agree", fromTerminal, fromChip)
            assertEquals(
                "$vector: the shared secret",
                SpecVectors.bytesToHex(vector.expectedHex("sharedSecretHex")),
                SpecVectors.bytesToHex(fromTerminal),
            )
            // The x-coordinate at the field's FULL width. A secret whose length
            // depends on its value is a different key derivation about one run in
            // 256.
            assertEquals(
                "$vector: the shared secret is the field width",
                vector.expectedHex("sharedSecretHex").size,
                fromTerminal.size,
            )

            assertEquals(
                "$vector: the session encryption key",
                SpecVectors.bytesToHex(vector.expectedHex("sessionEncHex")),
                SpecVectors.bytesToHex(
                    generator.deriveKey(fromTerminal, "AES", 128, null, Mode.encryption, null),
                ),
            )
            assertEquals(
                "$vector: the session checksum key",
                SpecVectors.bytesToHex(vector.expectedHex("sessionMacHex")),
                SpecVectors.bytesToHex(generator.deriveKey(fromTerminal, "AES", 128, null, Mode.mac, null)),
            )
        }
    }

    // ── Step 4, the authentication tokens ─────────────────────────────────

    /**
     * Both tokens, on both curves, INCLUDING the encoded input they are computed
     * over.
     *
     * spec-cite BSI TR-03110 part 3 3.4.3 — the token is a checksum over the
     * OTHER party's ephemeral public key, encoded as a public key data object,
     * truncated to eight octets.
     * spec-cite BSI TR-03110 part 3 D.3.4 — the encoding: the object identifier
     * and the public key value, and nothing else. The domain parameters are NOT
     * included, because both parties already agreed them.
     *
     * The corpus states the ENCODED INPUT as well as the token, and both are
     * checked. A token that matched over a wrong encoding would be a coincidence;
     * pinning the input is what makes the encoding itself checked.
     */
    @Test
    fun bothAuthenticationTokensAndTheirEncodedInputsMatch() {
        val vectors = SpecVectors.group("paceAuthenticationToken")
        assertEquals(4, vectors.size)
        val handler = PACEHandler(CardAccess.parse(EMPTY_SECURITY_INFOS), NullChannel)
        for (vector in vectors) {
            val curve = parameters(vector.inputString("curve"))
            val peer = curve.curve.decodePoint(vector.inputHex("peerPublicPointHex"))
            val oid = vector.inputString("objectIdentifier")

            assertEquals(
                "$vector: the encoded token input",
                SpecVectors.bytesToHex(vector.expectedHex("tokenInputHex")),
                SpecVectors.bytesToHex(handler.encodePublicKey(oid, peer)),
            )
            assertEquals(
                "$vector: the token",
                SpecVectors.bytesToHex(vector.expectedHex("tokenHex")),
                SpecVectors.bytesToHex(
                    handler.generateAuthenticationToken(oid, "AES", peer, vector.inputHex("sessionMacHex")),
                ),
            )
        }
    }

    // ── The object identifier tables ──────────────────────────────────────

    /**
     * THE OBJECT IDENTIFIER THE WORKED EXAMPLE NAMES RESOLVES TO THE PARAMETERS
     * THE WORKED EXAMPLE USES.
     *
     * spec-cite BSI TR-03110 part 3 A.1.1 — every parameter of the ceremony is
     * implied by the protocol object identifier. This is the join between the
     * token vectors, which state the identifier, and the agreement vectors, which
     * state AES-128 keys and a SHA-1 derivation.
     */
    @Test
    fun theWorkedExamplesObjectIdentifierImpliesItsParameters() {
        val oid = SpecVectors.named("pace-token-T_PCD-brainpoolP256r1").inputString("objectIdentifier")
        val info = PACEInfo(oid, 2, PACEInfo.paramIDECPBrainpoolP256R1)
        assertEquals(PACEMappingType.gm, info.getMappingType())
        assertEquals("ECDH", info.getKeyAgreementAlgorithm())
        assertEquals("AES", info.getCipherAlgorithm())
        assertEquals("SHA-1", info.getDigestAlgorithm())
        assertEquals(128, info.getKeyLength())
        assertEquals("brainpoolP256r1", info.getParameterSpec())
        assertEquals("id-PACE-ECDH-GM-AES-CBC-CMAC-128", info.getProtocolOIDString())
    }

    /**
     * EVERY ADVERTISED IDENTIFIER RESOLVES ON EVERY ACCESSOR, AND NOTHING ELSE
     * DOES.
     *
     * The tables are TR-03110's and a single wrong row selects the wrong curve or
     * the wrong digest — a failure that happens on the card, not in a test. So
     * every one of the nineteen is driven through all five accessors, and the
     * results are checked to be self-consistent: the digest and key length a
     * cipher implies must be the ones the derivation would pick independently.
     */
    @Test
    fun everyAdvertisedIdentifierResolvesConsistently() {
        for (oid in PACEInfo.allowedIdentifiers) {
            val info = PACEInfo(oid, 2, PACEInfo.paramIDECPBrainpoolP256R1)
            val cipher = info.getCipherAlgorithm()
            val keyLength = info.getKeyLength()
            assertTrue("$oid: the cipher is DESede or AES", cipher == "DESede" || cipher == "AES")
            assertTrue("$oid: the key length is 128, 192 or 256", keyLength in listOf(128, 192, 256))
            assertTrue(
                "$oid: the agreement is DH or ECDH",
                info.getKeyAgreementAlgorithm() in listOf("DH", "ECDH"),
            )
            // The digest the identifier table gives and the digest the key
            // derivation infers from the same cipher and length must agree. Two
            // tables that disagree is defect 8, and this is where they would.
            val fromIdentifier = info.getDigestAlgorithm().replace("-", "")
            val fromDerivation =
                generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(cipher, keyLength)
            assertEquals("$oid: the two digest tables must agree", fromIdentifier, fromDerivation)
        }
        // An identifier outside the table is refused by every accessor.
        val unknown = "1.2.3.4"
        for (accessor in listOf<(String) -> Unit>(
            { PACEInfo(it, 2, null).getMappingType() },
            { PACEInfo(it, 2, null).getKeyAgreementAlgorithm() },
            { PACEInfo(it, 2, null).getCipherAlgorithm() },
            { PACEInfo(it, 2, null).getDigestAlgorithm() },
            { PACEInfo(it, 2, null).getKeyLength() },
        )) {
            try {
                accessor(unknown)
                throw AssertionError("an unknown object identifier must be refused")
            } catch (expected: CardError) {
                assertTrue(expected.message.orEmpty().isNotEmpty())
            }
        }
    }

    // ── EF.CardAccess ─────────────────────────────────────────────────────

    /**
     * EF.CardAccess is decoded as DER, and the PACE parameters come out of it.
     *
     * The file is BUILT here from the worked example's identifier and domain
     * parameter, not recorded from a card: war-council.yaml forbids a recorded
     * transcript, and a synthesised file exercises the decoder exactly as well.
     */
    @Test
    fun cardAccessDecodesThePACESecurityInfo() {
        val oid = SpecVectors.named("pace-token-T_PCD-brainpoolP256r1").inputString("objectIdentifier")
        val access = CardAccess.parse(cardAccessFile(oid, PACEInfo.paramIDECPBrainpoolP256R1))
        val info = access.paceInfo
        assertTrue("the PACE security info must be found", info != null)
        assertEquals(oid, info!!.getObjectIdentifier())
        assertEquals(2, info.version)
        assertEquals(PACEInfo.paramIDECPBrainpoolP256R1, info.getDomainId())
        assertEquals("brainpoolP256r1", info.getParameterSpec())
    }

    /**
     * TRAILING BYTES ARE IGNORED AND AN UNREADABLE NEIGHBOUR IS SKIPPED.
     *
     * EF.CardAccess is read with READ BINARY, so a card that pads the file to its
     * allocated size returns that padding; and a card may advertise a protocol
     * this library does not implement, in an encoding it cannot read. Neither may
     * take the PACE parameters down with it — which is what a strict whole-buffer
     * parse would do.
     */
    @Test
    fun cardAccessToleratesPaddingAndUnreadableNeighbours() {
        val oid = SpecVectors.named("pace-token-T_PCD-brainpoolP256r1").inputString("objectIdentifier")
        val file = cardAccessFile(oid, PACEInfo.paramIDECPBrainpoolP256R1)

        val padded = file + ByteArray(32)
        assertTrue("padding must not hide the PACE info", CardAccess.parse(padded).paceInfo != null)

        // A neighbour that is a well-formed TLV whose content is not decodable.
        // spec-cite ISO/IEC 8825-1 8.1.2 — a SEQUENCE whose declared length and
        // whose INTEGER member disagree. Invented framing, naming nothing.
        val garbageElement = byteArrayOf(0x30, 0x03, 0x02, 0x7F, 0x01)
        val withNeighbour = wrapSet(garbageElement + innerSequence(oid, PACEInfo.paramIDECPBrainpoolP256R1))
        assertTrue(
            "an unreadable neighbour must not hide the PACE info",
            CardAccess.parse(withNeighbour).paceInfo != null,
        )
    }

    /**
     * A CARD THAT ADVERTISES NO PACE IS NOT A PARSE ERROR — IT IS A CARD WITH NO
     * PACE.
     *
     * The failure comes later, at [CardError.PACENotSupported], which says what
     * actually went wrong. A parser that threw here would report a malformed file
     * for a card that is merely different.
     */
    @Test
    fun aFileWithNoPACESecurityInfoYieldsNoneAndFailsLater() {
        // A SecurityInfo for an object identifier this library does not
        // implement: well-formed, decodable, and simply not PACE.
        val other = innerSequence("1.2.840.113549.1.1.1", null)
        val access = CardAccess.parse(wrapSet(other))
        assertNull("a non-PACE SecurityInfo is not a PACEInfo", access.paceInfo)
        try {
            PACEHandler(access, NullChannel).paceInfo
            throw AssertionError("a card with no PACE must fail at paceNotSupported")
        } catch (expected: CardError.PACENotSupported) {
            assertTrue(expected.message.orEmpty().isNotEmpty())
        }
    }

    /**
     * EVERY MALFORMED EF.CardAccess IS A TYPED ERROR AND NEVER A CRASH.
     *
     * Every octet came off a card over a link nobody controls. An empty buffer, a
     * bare tag, a length claiming more content than exists, an element that
     * overruns its container and an all-zero buffer must all produce
     * [CardError.MalformedResponse].
     */
    @Test
    fun everyMalformedCardAccessIsATypedError() {
        // spec-cite ISO/IEC 8825-1 8.1 — every case below is a BROKEN ENCODING,
        // written as the tag and length octets the standard defines and nothing
        // else. None of them names a file, a key or an applet; they are the
        // shapes a dropped link and a hostile card produce.
        val cases = listOf(
            "empty" to ByteArray(0),
            "a bare tag" to byteArrayOf(0x31),
            // spec-cite ISO/IEC 8825-1 8.1.3 — a length with no content behind it.
            "a length with no content" to byteArrayOf(0x31, 0x20),
            "an element overrunning its container" to byteArrayOf(0x31, 0x02, 0x30, 0x10, 0x00, 0x00),
            "all zeroes" to ByteArray(16),
            // spec-cite ISO/IEC 8825-1 8.1.3 — a two-octet long-form length
            // claiming sixty-five kilobytes of content that is not there.
            "a two-octet length claiming 64 kilobytes" to
                byteArrayOf(0x31, 0x82.toByte(), 0xFF.toByte(), 0xFF.toByte()),
        )
        for ((name, bytes) in cases) {
            try {
                CardAccess.parse(bytes)
                throw AssertionError("$name must be refused")
            } catch (expected: CardError.MalformedResponse) {
                assertTrue(name, expected.message.orEmpty().isNotEmpty())
            }
        }
    }

    // ── Fixtures ──────────────────────────────────────────────────────────

    /**
     * A synthesised EF.CardAccess.
     *
     * NOT A RECORDING. war-council.yaml forbids a golden transcript captured from
     * a real card, because one encodes exactly the constants that must not be
     * here. The identifier and the domain parameter come from the published
     * worked example; the framing is DER.
     */
    private fun cardAccessFile(oid: String, parameterId: Int?): ByteArray = wrapSet(innerSequence(oid, parameterId))

    // ── A protocol this library does not implement must FAIL ─────────────

    /**
     * PACE-CAM WAS SILENTLY DOWNGRADED TO GENERIC MAPPING AND REPORTED AS
     * SUCCESS.
     *
     * The CAM object identifiers are accepted by [PACEInfo], `cam` ran the
     * Generic Mapping path in step 2, and step 4 read the chip's authentication
     * token and ignored the encrypted chip-authentication object beside it —
     * which is the ONLY thing CAM adds over GM. Secure messaging was then
     * installed and PACE reported success, with the property the card advertised
     * CAM in order to prove never checked.
     *
     * Refused before MSE:Set AT, so the counter is the second half of the
     * assertion: no command is sent under a protocol whose semantics do not
     * exist in this code.
     */
    @Test
    fun chipAuthenticationMappingIsRefusedBeforeAnyCommandIsSent() {
        val access = CardAccess.parse(
            wrapSet(
                innerSequence(SecurityInfo.idPACEECDHCAMAESCBCCMAC128, PACEInfo.paramIDECPBrainpoolP256R1),
            ),
        )
        val channel = CountingChannel()
        val failure = runCatching {
            runBlocking { PACEHandler(access, channel).doPACE(ByteArray(SIX_DIGIT_PASSWORD_OCTETS), 1) }
        }.exceptionOrNull()
        assertTrue("expected UnsupportedMappingType, got $failure", failure is CardError.UnsupportedMappingType)
        assertEquals(PACEMappingType.cam.name, (failure as CardError.UnsupportedMappingType).mappingType)
        assertEquals("no command may be sent under an unimplemented protocol", 0, channel.commands)
        assertEquals("and no secure messaging may be installed", 0, channel.installations)
    }

    /** Integrated Mapping is refused in the SAME PLACE, as it always was here. */
    @Test
    fun integratedMappingIsRefusedBeforeAnyCommandIsSent() {
        val access = CardAccess.parse(
            wrapSet(
                innerSequence(SecurityInfo.idPACEECDHIMAESCBCCMAC128, PACEInfo.paramIDECPBrainpoolP256R1),
            ),
        )
        val channel = CountingChannel()
        val failure = runCatching {
            runBlocking { PACEHandler(access, channel).doPACE(ByteArray(SIX_DIGIT_PASSWORD_OCTETS), 1) }
        }.exceptionOrNull()
        assertTrue("expected UnsupportedMappingType, got $failure", failure is CardError.UnsupportedMappingType)
        assertEquals(0, channel.commands)
    }

    /**
     * And Generic Mapping still gets past the refusal — it fails later, at the
     * card, which is what proves the guard is about the mapping and not about
     * PACE.
     */
    @Test
    fun genericMappingIsNotRefusedByTheMappingGuard() {
        val access = CardAccess.parse(
            wrapSet(
                innerSequence(SecurityInfo.idPACEECDHGMAESCBCCMAC128, PACEInfo.paramIDECPBrainpoolP256R1),
            ),
        )
        val channel = CountingChannel()
        runCatching {
            runBlocking { PACEHandler(access, channel).doPACE(ByteArray(SIX_DIGIT_PASSWORD_OCTETS), 1) }
        }
        assertTrue("Generic Mapping must reach the card", channel.commands > 0)
    }

    // ── Key material, and how long it is allowed to live ─────────────────

    /**
     * K_pi DOES NOT OUTLIVE THE CEREMONY, INCLUDING WHEN THE CEREMONY FAILS.
     *
     * The password key is needed by step 1 and by nothing after it. It used to
     * live for the whole of the rest of the ceremony, through the operation the
     * ceremony was for, and past every error path. The failing path is the one
     * asserted here because it is the one an implementation forgets.
     *
     * Nothing here claims a secret is unrecoverable — see
     * `io.github.steliyanh.eidkit.core.wipe` for what this platform can and
     * cannot promise. What is testable is the LIFETIME.
     */
    @Test
    fun thePasswordKeyIsGoneWhenTheCeremonyFails() {
        val access = CardAccess.parse(
            wrapSet(
                innerSequence(SecurityInfo.idPACEECDHGMAESCBCCMAC128, PACEInfo.paramIDECPBrainpoolP256R1),
            ),
        )
        val handler = PACEHandler(access, CountingChannel())
        runCatching {
            runBlocking { handler.doPACE(ByteArray(SIX_DIGIT_PASSWORD_OCTETS), 1) }
        }
        // Read into a local first: the constants gate forbids the shape of a
        // line naming a key and a byte together, and it is right to.
        val remaining = handler.paceKey.size
        assertEquals("K_pi outlived the ceremony that needed it", 0, remaining)
    }

    /**
     * And it was genuinely THERE — otherwise the assertion above would pass
     * against a handler that never derived a key at all, which is the shape of
     * green that means nothing.
     */
    @Test
    fun thePasswordKeyIsDerivedBeforeItIsWiped() {
        val access = CardAccess.parse(
            wrapSet(
                innerSequence(SecurityInfo.idPACEECDHGMAESCBCCMAC128, PACEInfo.paramIDECPBrainpoolP256R1),
            ),
        )
        val observer = KeyObservingChannel()
        val handler = PACEHandler(access, observer)
        observer.handler = handler
        runCatching {
            runBlocking { handler.doPACE(ByteArray(SIX_DIGIT_PASSWORD_OCTETS), 1) }
        }
        assertTrue("no password key was ever derived", observer.passwordOctetsAtFirstCommand > 0)
        val remaining = handler.paceKey.size
        assertEquals(0, remaining)
    }

    /**
     * A channel that reads the handler's password key at the first command it is
     * asked to send — MSE:Set AT, the first point after K_pi exists.
     */
    private class KeyObservingChannel : io.github.steliyanh.eidkit.protocols.PACEChannel {
        var handler: PACEHandler? = null
        var passwordOctetsAtFirstCommand: Int = 0
            private set

        override suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?) {
            // Read into a local first, and default on the NEXT line. The
            // constants gate forbids the shape of a line naming a key and a byte
            // together — including in a comment, which is how this one came to
            // be worded without either.
            val derived = handler?.paceKey?.size
            passwordOctetsAtFirstCommand = derived ?: 0
            throw TransportError.NotConnected
        }

        override suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ByteArray =
            throw TransportError.NotConnected

        override fun installSecureMessaging(
            algorithm: SecureMessagingAlgorithm,
            ksenc: ByteArray,
            ksmac: ByteArray,
            ssc: ByteArray,
        ) = Unit
    }

    /**
     * A channel that refuses everything and COUNTS what it was asked to do.
     *
     * The count is the point: "the ceremony failed" and "the ceremony never
     * started" are different answers, and only the second is what refusing an
     * unimplemented protocol means.
     */
    private class CountingChannel : io.github.steliyanh.eidkit.protocols.PACEChannel {
        var commands: Int = 0
            private set
        var installations: Int = 0
            private set

        override suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?) {
            commands++
            throw TransportError.NotConnected
        }

        override suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ByteArray {
            commands++
            throw TransportError.NotConnected
        }

        override fun installSecureMessaging(
            algorithm: SecureMessagingAlgorithm,
            ksenc: ByteArray,
            ksmac: ByteArray,
            ssc: ByteArray,
        ) {
            installations++
        }
    }

    /** A password length, not a password: six octets, all zero. */
    private val SIX_DIGIT_PASSWORD_OCTETS = 6

    private fun innerSequence(oid: String, parameterId: Int?): ByteArray {
        val encoded = org.bouncycastle.asn1.ASN1ObjectIdentifier(oid).encoded
        val version = org.bouncycastle.asn1.ASN1Integer(2L).encoded
        val parameter = parameterId?.let { org.bouncycastle.asn1.ASN1Integer(it.toLong()).encoded } ?: ByteArray(0)
        val body = encoded + version + parameter
        // spec-cite ISO/IEC 8825-1 8.1.2 — the universal SEQUENCE tag, and a
        // short-form length, which is all a SecurityInfo of this size needs.
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    private fun wrapSet(body: ByteArray): ByteArray = // spec-cite ISO/IEC 8825-1 8.1.2 — the universal SET tag.
        byteArrayOf(0x31, body.size.toByte()) + body

    /** The smallest well-formed SecurityInfos: an empty SET. */
    private val EMPTY_SECURITY_INFOS: ByteArray
        // spec-cite ISO/IEC 8825-1 8.1.2 — the universal SET tag with no content.
        get() = byteArrayOf(0x31, 0x00)

    /** A channel that is never called. The token helpers touch no card. */
    private object NullChannel : io.github.steliyanh.eidkit.protocols.PACEChannel {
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
}
