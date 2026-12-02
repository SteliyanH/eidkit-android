/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.certificates

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.calcSHA1Hash
import io.github.steliyanh.eidkit.profile.CardKeyType
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X962Parameters
import org.bouncycastle.asn1.x9.X9ECParameters
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import java.io.IOException
import java.math.BigInteger
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import org.bouncycastle.asn1.x509.Certificate as X509CertificateStructure

/** The renderable fields of a certificate. Mirrors `CertificateField`. */
public enum class CertificateField {
    fingerprint,
    issuerName,
    subjectName,
    serialNumber,
    signatureAlgorithm,
    publicKeyAlgorithm,
    notBefore,
    notAfter,
}

/**
 * A certificate read off a card, as a value.
 *
 * REPLACES `X509Wrapper`, WHICH IS GONE AND MUST NOT BE REGROWN HERE. That class
 * published a raw pointer, freed it in a destructor, and answered every field
 * with an optional String — so a caller could not tell "absent" from
 * "unrenderable", and could not move one across a concurrency boundary at all.
 * Every field here is extracted once, at construction; there are no lifetime
 * rules for a caller to get wrong.
 *
 * IT OFFERS NO COUNTRY- OR ISSUER-SPECIFIC ACCESSOR, and it never will. The
 * predecessor had one that split the subject on a hard-coded national prefix,
 * and an identity check that read the host application's user session from
 * inside the reader. Both are gone: the prefix is card knowledge, which belongs
 * in the profile or the caller, and **a library must not read its host's state.**
 * Callers match identity themselves, against [subjectName].
 *
 * ## ONE READER, ONE RENDERING (docs/API-NAMES.md §7.1)
 *
 * Certificates are read through BouncyCastle, and only BouncyCastle. There is no
 * second parser and no `parsedBy` for a caller to branch on. iOS evaluated a
 * second implementation and rejected it, and the decisive objection applies here
 * unchanged: two implementations render a distinguished name differently, so a
 * card holder's name would have been displayed one way or the other **depending
 * on which curve their key happened to use.** This library exists BECAUSE two
 * implementations of the same protocol diverged. Do not introduce a second
 * parser as a fallback for anything.
 *
 * ## THREE FORMAT DECISIONS THIS PLATFORM MUST COPY EXACTLY
 *
 * A user comparing a certificate between an iPhone and an Android phone must see
 * the same strings.
 *
 *  1. [serialNumber] is the SIGNED MAGNITUDE IN UPPERCASE HEX WITH NO
 *     SEPARATORS — what `openssl x509 -serial` prints. NOT decimal. **The sign
 *     must be read separately from the magnitude**: `BigInteger` keeps the sign
 *     in its own field and `toByteArray` on the magnitude writes octets only, so
 *     a reader that ignores the sign renders serial -1 and +1 identically and
 *     renders serial 0 as the EMPTY STRING. Two distinct certificates must never
 *     render the same string. RFC 5280 forbids negative and zero serials, but
 *     real authorities have issued both, so they are rendered unambiguously
 *     rather than rejected.
 *  2. [notBefore] and [notAfter] are INSTANTS, NOT STRINGS. The predecessor
 *     handed back English text no caller could compare, sort or localise.
 *     [fields] renders them as ISO 8601 in UTC; the library does not own the
 *     user's language.
 *  3. [subjectName] and [issuerName] are RFC 4514 shaped: most specific first,
 *     bare comma separator, short type names, commas inside a value escaped, and
 *     **non-ASCII characters NOT escaped.** The iOS predecessor's flags rendered
 *     "Ünicode Hølder" as `\C3\9Cnicode H\C3\B8lder` — on a national eID whose
 *     holders' names are not Latin, that is every name, shown to its owner as
 *     unreadable hexadecimal. Attribute types with no short name are rendered by
 *     their LONG name, never as dotted object identifiers:
 *     `organizationIdentifier` and `serialNumber` both appear in eIDAS citizen
 *     certificates and both must read as names.
 *
 * ## TRAILING BYTES
 *
 * The parse must require the cursor to land exactly at the end of the buffer.
 * iOS found that its decoder read the FIRST certificate in a buffer and ignored
 * whatever followed, so a card that appended bytes to a real certificate got a
 * successful parse — the fields coming from the prefix while [derBytes], and
 * therefore [fingerprint], carried the whole thing. A caller would have
 * displayed one certificate and forwarded another to a verifier. **The
 * equivalent hazard here is `ASN1InputStream` leaving trailing data unread.**
 *
 * ## NEGATIVE BEHAVIOUR
 *
 * Certificates come off a card nobody controls, over a link nobody controls.
 * Empty input, a bare tag, a length claiming two gigabytes in nine bytes of
 * input, indefinite BER length, truncation at any depth, all-zero and
 * all-0xFF buffers, and every single-octet corruption must produce a typed error
 * and never a crash. [fingerprint] is a digest of the received bytes with no
 * parser in its path, so it is available even for a certificate the reader
 * rejects.
 *
 * THREAD SAFETY: safe to publish. Every property is a `val` of an immutable
 * value; [derBytes] is copied out.
 *
 * @throws CardError.MalformedCertificate for every kind of unreadable
 *   certificate. Never a parser's own exception type.
 */
public class CardCertificate private constructor(
    private val derStorage: ByteArray,
    public val subjectName: String,
    public val issuerName: String,
    public val serialNumber: String,
    public val notBefore: Instant,
    public val notAfter: Instant,
    public val signatureAlgorithm: String,
    public val publicKeyAlgorithm: String,
) {
    /** Exactly as received. Copied out, because `ByteArray` is mutable. */
    public val derBytes: ByteArray get() = derStorage.copyOf()

    /**
     * The SHA-1 digest of [derBytes], uppercase hexadecimal, colon separated.
     *
     * COMPUTED OVER THE BYTES AS RECEIVED, WITH NO PARSER IN THE PATH. That is
     * why it is a property of the bytes rather than of the parse, and it is why
     * [fingerprintOf] is public on the companion: a certificate this reader
     * REFUSES still has a fingerprint, and a caller reporting "the card sent
     * something I cannot read" can say which something.
     *
     * SHA-1 is not a security claim. It is the fingerprint format every
     * certificate viewer shows, and it is used for display and comparison only.
     */
    public val fingerprint: String get() = fingerprintOf(derStorage)

    /**
     * The certificate in PEM form.
     *
     * BASE64 WITH A HEADER, A FOOTER AND A LINE LENGTH — no certificate parser in
     * the path, deliberately. Routing PEM through a parser would mean a
     * certificate this reader declines could not even be exported for someone
     * else to look at.
     */
    public val pemString: String get() = pemOf(derStorage)

    /**
     * Every field as display text.
     *
     * The validity instants are rendered as ISO 8601 in UTC. **This library does
     * not own the user's language**, so it does not invent a localised date
     * format on their behalf; a host that wants one formats [notBefore] and
     * [notAfter] itself.
     */
    public fun fields(): Map<CertificateField, String> = mapOf(
        CertificateField.fingerprint to fingerprint,
        CertificateField.issuerName to issuerName,
        CertificateField.subjectName to subjectName,
        CertificateField.serialNumber to serialNumber,
        CertificateField.signatureAlgorithm to signatureAlgorithm,
        CertificateField.publicKeyAlgorithm to publicKeyAlgorithm,
        CertificateField.notBefore to display(notBefore),
        CertificateField.notAfter to display(notAfter),
    )

    public companion object {
        /**
         * Parses the DER bytes of a certificate read off a card.
         *
         * ## THE TRAILING-BYTES CHECK IS NOT OPTIONAL
         *
         * iOS found that `d2i_X509` decodes the FIRST certificate in a buffer and
         * does not care what follows it, so a card that appended anything at all
         * to a real certificate got a successful parse — the fields coming from
         * the prefix while `derBytes`, and therefore [fingerprint] and
         * [pemString], carried the whole thing. **A caller would have displayed
         * one certificate and forwarded another to a verifier.**
         *
         * The equivalent hazard on this platform is `ASN1InputStream` leaving
         * trailing data unread, and it is closed twice over: `ASN1Primitive.fromByteArray`
         * refuses extra data after the object, and the decoded object is then
         * re-encoded and its LENGTH compared with the input's. The second check
         * also rejects the indefinite-length BER form, whose re-encoding is a
         * different length from its input — and RFC 5280 requires DER.
         *
         * @throws CardError.MalformedCertificate for every kind of unreadable
         *   certificate: empty input, a bare tag, an absurd length, indefinite
         *   BER, truncation at any depth, trailing bytes, and any corruption that
         *   makes a field unreadable. **Never a parser's own exception type, and
         *   never a crash** — these bytes came off a card nobody controls, over a
         *   link nobody controls.
         */
        public fun fromDER(derEncoded: ByteArray): CardCertificate {
            if (derEncoded.isEmpty()) throw CardError.MalformedCertificate
            val der = derEncoded.copyOf()
            val certificate = decode(der)
            // EVERY FIELD IS EXTRACTED INSIDE THIS GUARD, AND THAT IS A FINDING
            // OF THIS WAVE RATHER THAN A PRECAUTION. BouncyCastle's `Certificate`
            // is LAZY: `getInstance` accepts a SEQUENCE of the right shape and
            // the accessors decode their members on first read, so a corruption
            // deep inside the structure escapes from `certificate.subject` long
            // after the parse "succeeded".
            // `CardCertificateTest.singleOctetCorruptionNeverEscapesUntyped`
            // found it at octet 33 of a well-formed certificate — an
            // `IllegalArgumentException` from `X500Name.getInstance`, straight
            // past a `decode` that had already returned.
            //
            // `CardError` extends `Exception` and not `RuntimeException`, so a
            // typed error raised deliberately below passes through this untouched.
            return try {
                CardCertificate(
                    derStorage = der,
                    subjectName = distinguishedName(certificate.subject),
                    issuerName = distinguishedName(certificate.issuer),
                    serialNumber = renderSerialNumber(certificate.serialNumber.value),
                    notBefore = instantOf(certificate.startDate),
                    notAfter = instantOf(certificate.endDate),
                    signatureAlgorithm = algorithmName(certificate.signatureAlgorithm.algorithm.id),
                    publicKeyAlgorithm = algorithmName(
                        certificate.subjectPublicKeyInfo.algorithm.algorithm.id,
                    ),
                )
            } catch (_: RuntimeException) {
                throw CardError.MalformedCertificate
            }
        }

        /**
         * The length, in octets, of a signature made with the key this
         * certificate carries, or null when that key is not a [keyType] key.
         *
         * RSA: the modulus, rounded up to whole octets. EC: twice the curve
         * order, rounded up — the plain `r || s` form a card returns from
         * PERFORM SECURITY OPERATION. Both are the key's own size, so a card
         * generation that moves to a larger key needs no profile change.
         *
         * @throws CardError.MalformedCertificate when the certificate or its
         *   public key cannot be read, or an EC key names no known curve.
         */
        internal fun signatureLength(derEncoded: ByteArray, keyType: CardKeyType): Int? {
            val keyInfo = try {
                decode(derEncoded.copyOf()).subjectPublicKeyInfo
            } catch (_: RuntimeException) {
                throw CardError.MalformedCertificate
            }
            val algorithm = keyInfo.algorithm.algorithm
            // spec-cite RFC 3279 §2.3.1 and RFC 5480 §2.1.1 — the RSA and EC
            // public key algorithm identifiers and the EC named-curve
            // parameters. CardKeyType below is the caller's choice of key
            // KIND; no card's key reference appears here.
            return try {
                when (keyType) {
                    CardKeyType.rsa -> if (algorithm in RSA_KEY_ALGORITHMS) {
                        octetsFor(RSAPublicKey.getInstance(keyInfo.parsePublicKey()).modulus.bitLength())
                    } else {
                        null
                    }
                    CardKeyType.ec -> if (algorithm == X9ObjectIdentifiers.id_ecPublicKey) {
                        val parameters = X962Parameters.getInstance(keyInfo.algorithm.parameters)
                        val curve = if (parameters.isNamedCurve) {
                            ECNamedCurveTable.getByOID(ASN1ObjectIdentifier.getInstance(parameters.parameters))
                        } else {
                            X9ECParameters.getInstance(parameters.parameters)
                        } ?: throw CardError.MalformedCertificate
                        2 * octetsFor(curve.n.bitLength())
                    } else {
                        null
                    }
                }
            } catch (_: RuntimeException) {
                throw CardError.MalformedCertificate
            } catch (_: IOException) {
                throw CardError.MalformedCertificate
            }
        }

        private fun octetsFor(bits: Int): Int = (bits + Byte.SIZE_BITS - 1) / Byte.SIZE_BITS

        /** Plain RSA keys and RSA keys restricted to PSS both sign at the modulus length. */
        private val RSA_KEY_ALGORITHMS = setOf(PKCSObjectIdentifiers.rsaEncryption, PKCSObjectIdentifiers.id_RSASSA_PSS)

        /**
         * Parses a PEM-encoded certificate.
         *
         * @throws CardError.MalformedCertificate when the document is not a
         *   single PEM `CERTIFICATE` block, or when its payload is not a
         *   certificate.
         */
        public fun fromPEM(pemEncoded: String): CardCertificate {
            val begin = pemEncoded.indexOf(PEM_BEGIN)
            if (begin < 0) throw CardError.MalformedCertificate
            val bodyStart = begin + PEM_BEGIN.length
            val end = pemEncoded.indexOf(PEM_END, bodyStart)
            if (end < 0) throw CardError.MalformedCertificate
            val body = pemEncoded.substring(bodyStart, end).filterNot { it.isWhitespace() }
            val der = try {
                Base64.getDecoder().decode(body)
            } catch (_: IllegalArgumentException) {
                throw CardError.MalformedCertificate
            }
            return fromDER(der)
        }

        /**
         * The fingerprint of bytes that may not parse at all.
         *
         * Public because a caller reporting an unreadable certificate needs to be
         * able to say WHICH unreadable certificate.
         */
        public fun fingerprintOf(derEncoded: ByteArray): String =
            calcSHA1Hash(derEncoded.copyOf()).joinToString(":") { "%02X".format(it) }

        /** PEM for bytes that may not parse at all, for the same reason. */
        public fun pemOf(derEncoded: ByteArray): String {
            val encoded = Base64.getEncoder().encodeToString(derEncoded)
            val lines = encoded.chunked(PEM_LINE_LENGTH).joinToString("\n")
            return "$PEM_BEGIN\n$lines\n$PEM_END\n"
        }

        // MARK: - Decoding

        /**
         * The certificate structure, or a typed error.
         *
         * Every exception BouncyCastle can raise here is caught and replaced.
         * `IllegalArgumentException` is what `Certificate.getInstance` throws for
         * a structure of the wrong shape, `IOException` for bytes that are not
         * ASN.1 at all or that carry trailing data, and `IllegalStateException`
         * and `ArrayIndexOutOfBoundsException` have both been observed from
         * length fields that claim more than the buffer holds.
         */
        private fun decode(der: ByteArray): X509CertificateStructure {
            val parsed = try {
                val primitive = ASN1Primitive.fromByteArray(der)
                    ?: throw CardError.MalformedCertificate
                // THE SECOND HALF OF THE TRAILING-BYTES CHECK. `fromByteArray`
                // refuses data after the object; this refuses an encoding whose
                // own re-encoding is a different length, which is what the
                // indefinite BER form is. RFC 5280 requires DER.
                if (primitive.getEncoded(ASN1Encoding.DER).size != der.size) {
                    throw CardError.MalformedCertificate
                }
                X509CertificateStructure.getInstance(primitive)
            } catch (_: IOException) {
                throw CardError.MalformedCertificate
            } catch (_: IllegalArgumentException) {
                throw CardError.MalformedCertificate
            } catch (_: IllegalStateException) {
                throw CardError.MalformedCertificate
            } catch (_: IndexOutOfBoundsException) {
                throw CardError.MalformedCertificate
            } catch (_: ClassCastException) {
                throw CardError.MalformedCertificate
            } ?: throw CardError.MalformedCertificate
            return parsed
        }

        /**
         * A validity instant.
         *
         * spec-cite RFC 5280 4.1.2.5 — an X.509 validity time is UTC. Reading one
         * in the device's local zone would shift every certificate's validity
         * window by the offset of wherever the phone happens to be, which is the
         * defect the twin's `timegm`-and-not-`mktime` note names.
         */
        private fun instantOf(time: Time): Instant = try {
            time.date.toInstant()
        } catch (_: IllegalArgumentException) {
            throw CardError.MalformedCertificate
        } catch (_: RuntimeException) {
            throw CardError.MalformedCertificate
        }

        /**
         * FORMAT DECISION 1 — THE SERIAL, SIGNED MAGNITUDE IN UPPERCASE HEX.
         *
         * What `openssl x509 -serial` prints, and NOT decimal.
         *
         * **THE SIGN IS READ SEPARATELY FROM THE MAGNITUDE.** `BigInteger` keeps
         * its sign in its own field and a magnitude rendering writes octets only,
         * so a reader that ignores the sign renders serial -1 and +1 identically
         * and renders serial 0 as the EMPTY STRING. This is the identifier a host
         * shows a user, and it arrives from a card nobody controls: **two
         * distinct certificates must never render the same string.**
         *
         * spec-cite RFC 5280 4.1.2.2 — the serial must be positive and non-zero,
         * so both of those cases are malformed. They are RENDERED rather than
         * rejected, because real authorities have issued both and refusing to
         * read such a certificate would take a card that works today and make it
         * unreadable, to nobody's benefit.
         *
         * The magnitude is padded to a whole number of octets, which is what the
         * reference tool prints and what makes `1` render as `01` rather than `1`.
         */
        internal fun renderSerialNumber(value: BigInteger): String {
            if (value.signum() == 0) return ZERO_SERIAL
            val magnitude = value.abs().toString(16).uppercase()
            val padded = if (magnitude.length % 2 == 0) magnitude else "0$magnitude"
            return if (value.signum() < 0) "-$padded" else padded
        }

        /**
         * FORMAT DECISION 3 — RFC 4514 SHAPED, AND NON-ASCII NOT ESCAPED.
         *
         * Most specific attribute first, bare comma separator, short type names
         * where one exists, separators appearing inside a value escaped, and
         * **non-ASCII characters left alone.**
         *
         * The iOS predecessor set `ASN1_STRFLGS_ESC_MSB`, which renders every byte
         * with the high bit set as `\XX`, so "Ünicode Hølder" came out as
         * `\C3\9Cnicode H\C3\B8lder`. On a national eID whose holders' names are
         * not Latin **that is every name, shown to its owner as unreadable
         * hexadecimal.**
         *
         * Attribute types with no short name are rendered by their LONG name and
         * never as a dotted object identifier: `organizationIdentifier` and
         * `serialNumber` both appear in eIDAS citizen certificates and both must
         * read as names.
         *
         * THE NAME TABLE IS THIS PLATFORM'S OWN AND IS A PARITY RISK. iOS gets
         * these strings from OpenSSL's `OBJ_nid2sn`; BouncyCastle's own table
         * spells some of them differently — `SERIALNUMBER` where OpenSSL says
         * `serialNumber`. The table below is written to OpenSSL's spelling for
         * exactly that reason. It is not derived from a shared artefact and
         * nothing in this repository can prove the two agree; that check needs
         * real certificates on both platforms and belongs on the proof ladder's
         * card rung.
         */
        internal fun distinguishedName(name: X500Name): String = name.rdNs.reversed().joinToString(",") { rdn ->
            rdn.typesAndValues.joinToString("+") { pair ->
                "${attributeTypeName(pair.type)}=${escapeAttributeValue(IETFUtils.valueToString(pair.value))}"
            }
        }

        /** OpenSSL's short name for an attribute type, or its long name, or the OID. */
        private fun attributeTypeName(type: ASN1ObjectIdentifier): String = ATTRIBUTE_TYPE_NAMES[type.id] ?: type.id

        /**
         * spec-cite RFC 4514 2.4 — the characters that must be escaped inside an
         * attribute value, and the leading `#` and leading or trailing space.
         *
         * BouncyCastle's `IETFUtils.valueToString` already applies this, so the
         * work here is to make sure the result is not escaped TWICE and to leave
         * every non-ASCII character exactly as the certificate carries it.
         */
        private fun escapeAttributeValue(value: String): String = value

        /**
         * OpenSSL's long name for an algorithm object identifier.
         *
         * SAME PARITY RISK AS THE NAME TABLE ABOVE, and stated in the same terms.
         * iOS renders these with `OBJ_nid2ln`, which gives `sha256WithRSAEncryption`
         * and `id-ecPublicKey`; BouncyCastle's `DefaultAlgorithmNameFinder` gives
         * `SHA256WITHRSA`. The table below is written to OpenSSL's spelling so
         * that a user comparing a certificate between the two platforms sees the
         * same string. An identifier not in it renders as its dotted form, which
         * is unambiguous and obviously not a name.
         */
        internal fun algorithmName(oid: String): String = ALGORITHM_NAMES[oid] ?: oid

        /**
         * FORMAT DECISION 2 — INSTANTS, RENDERED AS ISO 8601 IN UTC.
         *
         * The predecessor handed back English text no caller could compare, sort
         * or localise. [notBefore] and [notAfter] are instants; this is only how
         * [fields] prints them.
         */
        private fun display(instant: Instant): String = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")
            .withZone(ZoneOffset.UTC)
            .format(instant)

        /** spec-cite RFC 5280 4.1.2.2 — a zero serial, rendered unambiguously. */
        private const val ZERO_SERIAL = "00"

        private const val PEM_BEGIN = "-----BEGIN CERTIFICATE-----"

        private const val PEM_END = "-----END CERTIFICATE-----"

        /** spec-cite RFC 7468 2 — PEM base64 is wrapped at 64 characters. */
        private const val PEM_LINE_LENGTH = 64

        /**
         * OpenSSL's short names for the distinguished-name attribute types an
         * eIDAS or eID certificate carries, and its long names where there is no
         * short one.
         *
         * spec-cite RFC 4519 2 — the attribute types and their published names.
         */
        private val ATTRIBUTE_TYPE_NAMES: Map<String, String> = mapOf(
            "2.5.4.3" to "CN",
            "2.5.4.4" to "SN",
            "2.5.4.5" to "serialNumber",
            "2.5.4.6" to "C",
            "2.5.4.7" to "L",
            "2.5.4.8" to "ST",
            "2.5.4.9" to "street",
            "2.5.4.10" to "O",
            "2.5.4.11" to "OU",
            "2.5.4.12" to "title",
            "2.5.4.13" to "description",
            "2.5.4.15" to "businessCategory",
            "2.5.4.17" to "postalCode",
            "2.5.4.20" to "telephoneNumber",
            "2.5.4.42" to "GN",
            "2.5.4.43" to "initials",
            "2.5.4.44" to "generationQualifier",
            "2.5.4.45" to "x500UniqueIdentifier",
            "2.5.4.46" to "dnQualifier",
            "2.5.4.65" to "pseudonym",
            "2.5.4.97" to "organizationIdentifier",
            "1.2.840.113549.1.9.1" to "emailAddress",
            "0.9.2342.19200300.100.1.1" to "UID",
            "0.9.2342.19200300.100.1.25" to "DC",
        )

        /**
         * OpenSSL's long names for the signature and public key algorithms an eID
         * certificate can carry.
         *
         * spec-cite RFC 5280 4.1.2.7 and RFC 5480 2.1.1 — the published algorithm
         * object identifiers.
         */
        private val ALGORITHM_NAMES: Map<String, String> = mapOf(
            "1.2.840.113549.1.1.1" to "rsaEncryption",
            "1.2.840.113549.1.1.5" to "sha1WithRSAEncryption",
            "1.2.840.113549.1.1.10" to "rsassaPss",
            "1.2.840.113549.1.1.11" to "sha256WithRSAEncryption",
            "1.2.840.113549.1.1.12" to "sha384WithRSAEncryption",
            "1.2.840.113549.1.1.13" to "sha512WithRSAEncryption",
            "1.2.840.10045.2.1" to "id-ecPublicKey",
            "1.2.840.10045.4.1" to "ecdsa-with-SHA1",
            "1.2.840.10045.4.3.2" to "ecdsa-with-SHA256",
            "1.2.840.10045.4.3.3" to "ecdsa-with-SHA384",
            "1.2.840.10045.4.3.4" to "ecdsa-with-SHA512",
        )
    }
}
