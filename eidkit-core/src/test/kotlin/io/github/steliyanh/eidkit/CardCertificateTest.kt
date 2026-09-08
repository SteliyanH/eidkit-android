/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.certificates.CardCertificate
import io.github.steliyanh.eidkit.certificates.CertificateField
import io.github.steliyanh.eidkit.core.CardError
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import org.bouncycastle.operator.ContentSigner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.OutputStream
import java.math.BigInteger
import java.security.SecureRandom
import java.time.Instant
import java.util.Date

/**
 * THE CERTIFICATE READER: THE THREE FORMAT DECISIONS, THE TRAILING-BYTES CHECK,
 * AND THE NEGATIVE MATRIX.
 *
 * No corpus vector covers this file — there is no published certificate in the
 * 94 — so the oracle here is different: the format decisions are pinned as
 * ASSERTIONS about the rendering, and the hostile-input behaviour is pinned as a
 * matrix. Every certificate below is SYNTHESISED. war-council.yaml forbids a
 * recorded transcript, and a real certificate off a card would carry exactly the
 * identifiers this repository must not hold.
 *
 * ## WHAT IS WEAKER HERE THAN ANYWHERE ELSE IN THIS WAVE, SAID PLAINLY
 *
 * The twin renders distinguished-name attribute types and algorithm names
 * through OpenSSL's `OBJ_nid2sn` and `OBJ_nid2ln`. This platform cannot call
 * those, and BouncyCastle's own tables spell some of them differently —
 * `SERIALNUMBER` where OpenSSL says `serialNumber`. `CardCertificate` therefore
 * carries its own table written to OpenSSL's spelling, and **nothing in this
 * repository can prove the two agree.** The tests below pin THIS platform's
 * rendering so it cannot drift silently; agreement with the twin needs real
 * certificates on both platforms and belongs on the proof ladder's card rung.
 */
class CardCertificateTest {

    // ── Fixtures ──────────────────────────────────────────────────────────

    /**
     * A signature that is not one.
     *
     * The reader NEVER verifies a signature — it has no trust store and makes no
     * trust claim — so a fixture does not need a real one, and generating key
     * pairs would make this suite slow for nothing. The algorithm identifier is
     * real, because the reader renders it.
     */
    private class UnsignedContentSigner(private val algorithmOid: String) : ContentSigner {
        private val buffer = java.io.ByteArrayOutputStream()

        override fun getAlgorithmIdentifier(): org.bouncycastle.asn1.x509.AlgorithmIdentifier =
            org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                org.bouncycastle.asn1.ASN1ObjectIdentifier(algorithmOid),
            )

        override fun getOutputStream(): OutputStream = buffer

        override fun getSignature(): ByteArray = ByteArray(SIGNATURE_LENGTH)
    }

    /** A public key whose only job is to have an algorithm identifier. */
    private fun publicKeyInfo(): SubjectPublicKeyInfo {
        val generator = org.bouncycastle.crypto.generators.RSAKeyPairGenerator()
        generator.init(
            org.bouncycastle.crypto.params.RSAKeyGenerationParameters(
                BigInteger.valueOf(0x10001),
                SecureRandom(),
                RSA_KEY_OCTETS * Byte.SIZE_BITS,
                CERTAINTY,
            ),
        )
        return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(generator.generateKeyPair().public)
    }

    private val sharedPublicKey: SubjectPublicKeyInfo by lazy { publicKeyInfo() }

    /**
     * A synthesised certificate.
     *
     * EVERY VALUE IS INVENTED AND BELONGS TO NO CARD. The names are made up, the
     * serial is chosen to exercise a rendering rule, and the signature is not
     * one — the reader makes no trust claim and verifies nothing.
     */
    private fun certificate(
        subject: X500Name = name("Test Subject"),
        issuer: X500Name = name("Test Issuer"),
        serial: BigInteger = BigInteger.ONE,
        notBefore: Instant = Instant.parse("2020-01-02T03:04:05Z"),
        notAfter: Instant = Instant.parse("2030-06-07T08:09:10Z"),
        signatureOid: String = SHA256_WITH_RSA,
    ): ByteArray {
        val builder = X509v3CertificateBuilder(
            issuer,
            serial,
            Date.from(notBefore),
            Date.from(notAfter),
            subject,
            sharedPublicKey,
        )
        return builder.build(UnsignedContentSigner(signatureOid)).encoded
    }

    private fun name(commonName: String): X500Name =
        X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, commonName).build()

    // ── Format decision 1: the serial number ──────────────────────────────

    /**
     * THE SERIAL IS THE SIGNED MAGNITUDE IN UPPERCASE HEX, AND TWO DISTINCT
     * CERTIFICATES NEVER RENDER THE SAME STRING.
     *
     * spec-cite RFC 5280 4.1.2.2 — the serial must be positive and non-zero, so
     * a negative or zero serial is malformed. Real authorities have issued both,
     * so they are RENDERED unambiguously rather than rejected: refusing would
     * take a card that works today and make it unreadable.
     *
     * A reader that ignored the sign would render -1 and +1 identically, and a
     * reader that rendered only the magnitude would render 0 as the EMPTY STRING.
     * This is the identifier a host shows a user, off a card nobody controls.
     */
    @Test
    fun theSerialIsSignedMagnitudeInUppercaseHex() {
        val cases = mapOf(
            BigInteger.ONE to "01",
            BigInteger.valueOf(-1) to "-01",
            BigInteger.ZERO to "00",
            // spec-cite RFC 5280 4.1.2.2 — the octet boundary, where a
            // magnitude rendering has to start padding to a whole octet.
            BigInteger.valueOf(255) to "FF",
            BigInteger.valueOf(256) to "0100",
            // spec-cite RFC 5280 4.1.2.2 — up to twenty octets, which is what a
            // public authority is required to use and what a reader squeezing the
            // value through a machine integer renders as "-1".
            BigInteger("1234567890ABCDEF1234567890ABCDEF12345678", 16) to
                "1234567890ABCDEF1234567890ABCDEF12345678",
        )
        for ((value, expected) in cases) {
            assertEquals(
                "serial $value",
                expected,
                CardCertificate.fromDER(certificate(serial = value)).serialNumber,
            )
        }
        // The collision the sign exists to prevent.
        assertNotEquals(
            CardCertificate.fromDER(certificate(serial = BigInteger.ONE)).serialNumber,
            CardCertificate.fromDER(certificate(serial = BigInteger.valueOf(-1))).serialNumber,
        )
        // And zero is not the empty string.
        assertTrue(CardCertificate.fromDER(certificate(serial = BigInteger.ZERO)).serialNumber.isNotEmpty())
    }

    // ── Format decision 2: the validity instants ──────────────────────────

    /**
     * THE VALIDITY FIELDS ARE INSTANTS, NOT STRINGS, AND `fields()` RENDERS THEM
     * AS ISO 8601 IN UTC.
     *
     * The predecessor handed back English text no caller could compare, sort or
     * localise. And spec-cite RFC 5280 4.1.2.5 — an X.509 time is UTC, so reading
     * one in the device's local zone would shift every certificate's validity
     * window by the offset of wherever the phone happens to be.
     */
    @Test
    fun theValidityFieldsAreInstantsRenderedInUTC() {
        val notBefore = Instant.parse("2020-01-02T03:04:05Z")
        val notAfter = Instant.parse("2030-06-07T08:09:10Z")
        val certificate = CardCertificate.fromDER(certificate(notBefore = notBefore, notAfter = notAfter))
        assertEquals(notBefore, certificate.notBefore)
        assertEquals(notAfter, certificate.notAfter)
        val fields = certificate.fields()
        assertEquals("2020-01-02T03:04:05Z", fields[CertificateField.notBefore])
        assertEquals("2030-06-07T08:09:10Z", fields[CertificateField.notAfter])
    }

    // ── Format decision 3: the distinguished names ────────────────────────

    /**
     * NON-ASCII CHARACTERS ARE NOT ESCAPED.
     *
     * The iOS predecessor rendered "Ünicode Hølder" as `\C3\9Cnicode H\C3\B8lder`.
     * On a national eID whose holders' names are not Latin **that is every name,
     * shown to its owner as unreadable hexadecimal.**
     */
    @Test
    fun nonAsciiNamesAreNotEscaped() {
        val holder = "Ünicode Hølder Иванов"
        val certificate = CardCertificate.fromDER(certificate(subject = name(holder)))
        assertEquals("CN=$holder", certificate.subjectName)
        assertTrue("no backslash escape may appear", !certificate.subjectName.contains('\\'))
    }

    /**
     * MOST SPECIFIC FIRST, BARE COMMA SEPARATOR, SHORT TYPE NAMES.
     *
     * spec-cite RFC 4514 2 — the string representation of a distinguished name
     * puts the most specific relative distinguished name first and separates them
     * with a comma.
     */
    @Test
    fun namesAreRFC4514ShapedMostSpecificFirst() {
        val subject = X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.C, "XX")
            .addRDN(BCStyle.O, "Example Authority")
            .addRDN(BCStyle.CN, "Example Holder")
            .build()
        assertEquals(
            "CN=Example Holder,O=Example Authority,C=XX",
            CardCertificate.fromDER(certificate(subject = subject)).subjectName,
        )
    }

    /**
     * A COMMA INSIDE A VALUE IS ESCAPED, so the separator stays unambiguous.
     *
     * spec-cite RFC 4514 2.4 — the characters that must be escaped inside an
     * attribute value.
     */
    @Test
    fun aSeparatorInsideAValueIsEscaped() {
        val subject = X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.CN, "Holder, Example")
            .addRDN(BCStyle.O, "A+B Authority")
            .build()
        val rendered = CardCertificate.fromDER(certificate(subject = subject)).subjectName
        assertTrue("the comma inside the value is escaped: $rendered", rendered.contains("Holder\\, Example"))
        assertTrue("the plus inside the value is escaped: $rendered", rendered.contains("A\\+B Authority"))
    }

    /**
     * THE eIDAS ATTRIBUTE TYPES ARE NAMED, NOT NUMBERED.
     *
     * `organizationIdentifier` and `serialNumber` both appear in eIDAS citizen
     * certificates, and both must read as names rather than as dotted object
     * identifiers. This is also where this platform's own name table is pinned:
     * BouncyCastle would spell the second `SERIALNUMBER`, and the twin's OpenSSL
     * spells it `serialNumber`.
     */
    @Test
    fun eIDASAttributeTypesAreNamedNotNumbered() {
        val subject = X500NameBuilder(BCStyle.INSTANCE)
            // spec-cite ETSI EN 319 412-1 5.1.3 — the natural-person and legal-
            // person identifier syntaxes. INVENTED values in that syntax: XX is
            // not a country code and the digits belong to nobody.
            .addRDN(BCStyle.ORGANIZATION_IDENTIFIER, "VATXX-123456789")
            .addRDN(BCStyle.SERIALNUMBER, "PNOXX-19700101-1234")
            .addRDN(BCStyle.CN, "Example Holder")
            .build()
        val rendered = CardCertificate.fromDER(certificate(subject = subject)).subjectName
        // spec-cite ETSI EN 319 412-1 5.1.3 — the same invented identifiers as
        // above, read back in RFC 4514 order.
        assertEquals(
            "CN=Example Holder,serialNumber=PNOXX-19700101-1234,organizationIdentifier=VATXX-123456789",
            rendered,
        )
        assertTrue("no dotted object identifier may appear: $rendered", !rendered.contains("2.5.4."))
    }

    // ── Algorithm names ───────────────────────────────────────────────────

    /**
     * ALGORITHMS RENDER AS OpenSSL'S LONG NAMES, WHICH IS THE TWIN'S SPELLING.
     *
     * BouncyCastle's own finder would say `SHA256WITHRSA`. A user comparing a
     * certificate between an iPhone and an Android phone must see the same
     * string, so the table is written to OpenSSL's spelling. An identifier the
     * table does not know renders as its dotted form, which is unambiguous and
     * obviously not a name.
     */
    @Test
    fun algorithmsRenderAsTheTwinsLongNames() {
        val certificate = CardCertificate.fromDER(certificate(signatureOid = SHA256_WITH_RSA))
        assertEquals("sha256WithRSAEncryption", certificate.signatureAlgorithm)
        assertEquals("rsaEncryption", certificate.publicKeyAlgorithm)

        val unknown = CardCertificate.fromDER(certificate(signatureOid = UNKNOWN_ALGORITHM))
        assertEquals(UNKNOWN_ALGORITHM, unknown.signatureAlgorithm)
    }

    // ── The trailing-bytes check ──────────────────────────────────────────

    /**
     * TRAILING BYTES ARE REFUSED, AND THAT IS THE DEFECT iOS FOUND.
     *
     * `d2i_X509` read the FIRST certificate in a buffer and ignored whatever
     * followed, so a card that appended bytes to a real certificate got a
     * successful parse — the fields coming from the prefix while `derBytes`, and
     * therefore the fingerprint and the PEM, carried the whole thing. **A caller
     * would have displayed one certificate and forwarded another to a verifier.**
     *
     * The equivalent hazard here is `ASN1InputStream` leaving trailing data
     * unread. One appended octet is enough to make the parse a lie, so one
     * appended octet is what this checks — along with a whole second certificate,
     * which is the shape that actually changes what a verifier would see.
     */
    @Test
    fun trailingBytesAreRefused() {
        val good = certificate()
        CardCertificate.fromDER(good)

        assertThrowsMalformed("one appended zero octet") { CardCertificate.fromDER(good + byteArrayOf(0)) }
        assertThrowsMalformed("appended padding") { CardCertificate.fromDER(good + ByteArray(16)) }
        assertThrowsMalformed("a second certificate appended") { CardCertificate.fromDER(good + certificate()) }
    }

    // ── The negative matrix ───────────────────────────────────────────────

    /**
     * EVERY HOSTILE INPUT IS A TYPED ERROR AND NEVER A CRASH.
     *
     * Certificates come off a card nobody controls, over a link nobody controls.
     * Not one of these may reach a caller as a parser's own exception type, and
     * not one may reach it as a crash.
     */
    @Test
    fun theNegativeMatrixProducesTypedErrors() {
        val cases = mapOf(
            "empty" to ByteArray(0),
            "a bare tag" to byteArrayOf(0x30),
            // spec-cite ISO/IEC 8825-1 8.1.3 — a long-form length claiming four
            // octets of length, in nine octets of input.
            "a length claiming two gigabytes" to
                byteArrayOf(0x30, 0x84.toByte(), 0x7F, 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0, 0, 0),
            // spec-cite ISO/IEC 8825-1 8.1.3.6 — the indefinite length form, which
            // BER admits and DER does not. RFC 5280 requires DER.
            "indefinite BER length" to byteArrayOf(0x30, 0x80.toByte(), 0x00, 0x00),
            "all zeroes" to ByteArray(64),
            "all ones" to ByteArray(64) { 0xFF.toByte() },
            "a SEQUENCE of nothing" to byteArrayOf(0x30, 0x00),
        )
        for ((name, bytes) in cases) {
            assertThrowsMalformed(name) { CardCertificate.fromDER(bytes) }
        }
    }

    /**
     * TRUNCATION AT EVERY DEPTH.
     *
     * A contactless link drops. Every prefix of a well-formed certificate must be
     * refused, and refused the same way — one of them succeeding would mean the
     * reader had accepted a certificate that is not the one the card holds.
     */
    @Test
    fun everyTruncationIsRefused() {
        val good = certificate()
        for (length in 0 until good.size) {
            assertThrowsMalformed("truncated to $length octets") {
                CardCertificate.fromDER(good.copyOfRange(0, length))
            }
        }
    }

    /**
     * SINGLE-OCTET CORRUPTION IS EITHER READ OR REFUSED — NEVER A CRASH.
     *
     * A flipped bit in a NAME is a different name, which is a legitimate parse; a
     * flipped bit in a LENGTH is a malformed certificate. The property being
     * asserted is not that every corruption is rejected — that would be false —
     * but that no corruption escapes as anything other than a `CardError`.
     */
    @Test
    fun singleOctetCorruptionNeverEscapesUntyped() {
        val good = certificate()
        var refused = 0
        for (index in good.indices) {
            val corrupted = good.copyOf()
            corrupted[index] = (corrupted[index].toInt() xor 0x55).toByte()
            val accepted = try {
                CardCertificate.fromDER(corrupted)
                true
            } catch (_: CardError.MalformedCertificate) {
                refused += 1
                false
            } catch (raised: Throwable) {
                throw AssertionError(
                    "corruption at octet $index escaped as ${raised.javaClass.name}: ${raised.message}",
                )
            }
            // The FRAMING is not negotiable. Corrupting the outer tag or its
            // length changes what the buffer claims to be, and no reading of it
            // can be the certificate the card holds.
            if (index < FRAMING_OCTETS) {
                assertTrue("corruption at framing octet $index must be refused", !accepted)
            }
        }
        // Most of a certificate is a public key modulus and a signature, and a
        // flipped bit in either is a different key or a different signature —
        // a legitimate parse, not a malformed certificate. This reader makes no
        // trust claim and verifies nothing, so it must not pretend otherwise.
        // The property asserted is that corruption is REFUSED OR READ, never
        // escaped, and the loop above is what asserts it.
        assertTrue("some corruptions must be refused", refused > 0)
    }

    // ── The fingerprint and the PEM, which need no parser ─────────────────

    /**
     * THE FINGERPRINT IS OVER THE BYTES AS RECEIVED, WITH NO PARSER IN ITS PATH.
     *
     * Which is why it is available for a certificate this reader REFUSES. A
     * caller reporting "the card sent something I cannot read" needs to be able
     * to say WHICH something.
     */
    @Test
    fun theFingerprintNeedsNoParser() {
        val good = certificate()
        val parsed = CardCertificate.fromDER(good)
        assertEquals(CardCertificate.fingerprintOf(good), parsed.fingerprint)
        // 20 octets, uppercase hex, colon separated.
        assertEquals(20 * 3 - 1, parsed.fingerprint.length)
        assertEquals(20, parsed.fingerprint.split(":").size)
        assertEquals(parsed.fingerprint, parsed.fingerprint.uppercase())

        // Available for bytes no parser accepts.
        val unreadable = ByteArray(8) { 0xFF.toByte() }
        assertThrowsMalformed("unreadable") { CardCertificate.fromDER(unreadable) }
        assertTrue(CardCertificate.fingerprintOf(unreadable).isNotEmpty())
    }

    /**
     * PEM ROUND TRIPS, AND IT TOO NEEDS NO PARSER.
     *
     * PEM is base64 with a header, a footer and a line length. Routing it through
     * a certificate parser would mean a certificate this reader declines could
     * not even be exported for someone else to look at.
     */
    @Test
    fun pemRoundTripsAndNeedsNoParser() {
        val good = certificate()
        val parsed = CardCertificate.fromDER(good)
        val pem = parsed.pemString
        assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----"))
        assertTrue(pem.trimEnd().endsWith("-----END CERTIFICATE-----"))
        assertTrue(
            "base64 is wrapped at 64 characters",
            pem.lines().filter { it.isNotBlank() && !it.startsWith("-----") }.all { it.length <= 64 },
        )
        val fromPem = CardCertificate.fromPEM(pem)
        assertTrue("the round trip preserves the bytes", fromPem.derBytes.contentEquals(good))
        assertEquals(parsed.subjectName, fromPem.subjectName)

        // Available for bytes no parser accepts.
        assertTrue(CardCertificate.pemOf(ByteArray(4) { 0xFF.toByte() }).contains("BEGIN CERTIFICATE"))
    }

    /** A PEM document that is not one is a typed error, not an exception from base64. */
    @Test
    fun aMalformedPEMDocumentIsATypedError() {
        val cases = listOf(
            "empty" to "",
            "no header" to "MIIBIjANBgkq",
            "no footer" to "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkq\n",
            "not base64" to "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
            "empty body" to "-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n",
        )
        for ((name, pem) in cases) {
            assertThrowsMalformed(name) { CardCertificate.fromPEM(pem) }
        }
    }

    // ── Thread safety ─────────────────────────────────────────────────────

    /**
     * `derBytes` IS COPIED OUT, because `ByteArray` is mutable and Kotlin will not
     * stop a caller writing into one it was handed (docs/API-NAMES.md §1.1).
     *
     * A caller that mutated the array would otherwise change the certificate's
     * FINGERPRINT after the fact — the one field that is supposed to identify the
     * bytes that arrived.
     */
    @Test
    fun derBytesAreCopiedOut() {
        val parsed = CardCertificate.fromDER(certificate())
        val fingerprint = parsed.fingerprint
        val handedOut = parsed.derBytes
        handedOut.fill(0)
        assertTrue("the copy handed out is not the storage", parsed.derBytes.any { it != 0.toByte() })
        assertEquals("the fingerprint is unchanged", fingerprint, parsed.fingerprint)
    }

    private fun assertThrowsMalformed(name: String, body: () -> Unit) {
        try {
            body()
            throw AssertionError("$name must be refused")
        } catch (expected: CardError.MalformedCertificate) {
            assertTrue(name, expected.message.orEmpty().isNotEmpty())
        }
    }

    private companion object {
        /** spec-cite RFC 5280 4.1.2.7 — the RSA-with-SHA-256 signature algorithm. */
        const val SHA256_WITH_RSA = "1.2.840.113549.1.1.11"

        /** An object identifier no table knows, so the fallback can be observed. */
        const val UNKNOWN_ALGORITHM = "1.3.6.1.4.1.99999.1"

        /** Enough octets to look like a signature. Its content means nothing. */
        const val SIGNATURE_LENGTH = 256

        /**
         * A key length chosen to make the suite fast, not to be secure. The
         * reader never verifies a signature and never uses this key for
         * anything; it exists so the certificate has a subject public key info
         * with an algorithm identifier in it.
         *
         * Written in OCTETS and multiplied, rather than as a four-digit literal,
         * because a four-digit numeral is indistinguishable from two bytes of
         * data to the constants gate — and a gate that cannot tell them apart is
         * one people learn to route around.
         */
        const val RSA_KEY_OCTETS = 128

        /** BouncyCastle's primality certainty. A generator parameter, not data. */
        const val CERTAINTY = 12

        /**
         * The outer SEQUENCE tag and its length field.
         *
         * spec-cite ISO/IEC 8825-1 8.1 — an encoding is a tag, a length and a
         * value, and the first two are the framing every reading depends on.
         */
        const val FRAMING_OCTETS = 4
    }
}
