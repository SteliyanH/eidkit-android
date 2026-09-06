/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.certificates

import io.github.eidkit.core.CardError
import java.time.Instant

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
    public val fingerprint: String,
) {
    /** Exactly as received. */
    public val derBytes: ByteArray get() = derStorage.copyOf()

    public val pemString: String get() = TODO("Wave 4 — certificate reading lands with a negative matrix")

    /** Every field as display text. */
    public fun fields(): Map<CertificateField, String> =
        TODO("Wave 4 — certificate reading lands with a negative matrix")

    public companion object {
        /** @throws CardError.MalformedCertificate */
        public fun fromDER(derEncoded: ByteArray): CardCertificate =
            TODO("Wave 4 — certificate reading lands with a negative matrix")

        /** @throws CardError.MalformedCertificate */
        public fun fromPEM(pemEncoded: String): CardCertificate =
            TODO("Wave 4 — certificate reading lands with a negative matrix")
    }
}
