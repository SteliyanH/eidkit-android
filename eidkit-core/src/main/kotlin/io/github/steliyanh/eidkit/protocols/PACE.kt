/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.protocols

import io.github.steliyanh.eidkit.core.AES_BLOCK_SIZE
import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.DES_BLOCK_SIZE
import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.PACEStep
import io.github.steliyanh.eidkit.core.aesDecrypt
import io.github.steliyanh.eidkit.core.asn1Length
import io.github.steliyanh.eidkit.core.constantTimeEquals
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.core.error
import io.github.steliyanh.eidkit.core.information
import io.github.steliyanh.eidkit.core.mac
import io.github.steliyanh.eidkit.core.pad
import io.github.steliyanh.eidkit.core.toAsn1Length
import io.github.steliyanh.eidkit.core.tripleDESDecrypt
import io.github.steliyanh.eidkit.core.unwrapDO
import io.github.steliyanh.eidkit.core.wipe
import io.github.steliyanh.eidkit.core.wrapDO
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.math.ec.ECPoint
import org.bouncycastle.util.BigIntegers
import java.io.IOException
import java.math.BigInteger
import java.security.SecureRandom

/**
 * How the PACE nonce is mapped. Mirrors `PACEMappingType`.
 */
public enum class PACEMappingType { gm, im, cam }

/** Digest algorithms the ceremony can select. Mirrors `HashAlgorithm`. */
public enum class HashAlgorithm { sha1, sha256, sha384, sha512 }

/** Cipher families secure messaging can use. Mirrors `SecureMessagingAlgorithm`. */
public enum class SecureMessagingAlgorithm { des, aes }

/**
 * One entry of EF.CardAccess. Mirrors `SecurityInfo`.
 *
 * ```
 * SecurityInfo ::= SEQUENCE {
 *     protocol      OBJECT IDENTIFIER,
 *     requiredData  ANY DEFINED BY protocol,
 *     optionalData  ANY DEFINED BY protocol OPTIONAL }
 * ```
 *
 * DERIVED FROM AndyQ/NFCPassportReader BY WAY OF JMRTD — see NOTICE. The object
 * identifier constant names below are JMRTD's, letter for letter, and the
 * attribution for them is restored in this repository.
 *
 * **THE IDENTIFIERS ARE PROTOCOL, NOT CARD KNOWLEDGE.** spec-cite BSI TR-03110
 * part 3 A.1.1 — the PACE object identifier tree is published in the standard and
 * is identical for every card that implements PACE. They name a protocol, not a
 * file, a key or an applet.
 */
public open class SecurityInfo protected constructor(public val oid: String) {

    /**
     * The raw object identifier this security info declares.
     *
     * CONCRETE, NOT ABSTRACT. The source made this and [getProtocolOIDString]
     * abstract methods that trapped when called on the base class; storing the
     * identifier here removes both traps and the abstraction that needed them.
     */
    public open fun getObjectIdentifier(): String = oid

    /** The specification's readable name for the protocol, for logging. */
    public open fun getProtocolOIDString(): String = oid

    public companion object {
        // spec-cite BSI TR-03110 part 3 A.1.1 — the published PACE protocol
        // object identifier tree. Every value below is a node of that tree, and
        // names a protocol rather than anything belonging to a card.
        internal const val idBSI: String = "0.4.0.127.0.7"
        internal const val idPACE: String = "$idBSI.2.2.4"

        internal const val idPACEDHGM: String = "$idPACE.1"
        internal const val idPACEDHGM3DESCBCCBC: String = "$idPACEDHGM.1"
        internal const val idPACEDHGMAESCBCCMAC128: String = "$idPACEDHGM.2"
        internal const val idPACEDHGMAESCBCCMAC192: String = "$idPACEDHGM.3"
        internal const val idPACEDHGMAESCBCCMAC256: String = "$idPACEDHGM.4"

        internal const val idPACEECDHGM: String = "$idPACE.2"
        internal const val idPACEECDHGM3DESCBCCBC: String = "$idPACEECDHGM.1"
        internal const val idPACEECDHGMAESCBCCMAC128: String = "$idPACEECDHGM.2"
        internal const val idPACEECDHGMAESCBCCMAC192: String = "$idPACEECDHGM.3"
        internal const val idPACEECDHGMAESCBCCMAC256: String = "$idPACEECDHGM.4"

        internal const val idPACEDHIM: String = "$idPACE.3"
        internal const val idPACEDHIM3DESCBCCBC: String = "$idPACEDHIM.1"
        internal const val idPACEDHIMAESCBCCMAC128: String = "$idPACEDHIM.2"
        internal const val idPACEDHIMAESCBCCMAC192: String = "$idPACEDHIM.3"
        internal const val idPACEDHIMAESCBCCMAC256: String = "$idPACEDHIM.4"

        internal const val idPACEECDHIM: String = "$idPACE.4"
        internal const val idPACEECDHIM3DESCBCCBC: String = "$idPACEECDHIM.1"
        internal const val idPACEECDHIMAESCBCCMAC128: String = "$idPACEECDHIM.2"
        internal const val idPACEECDHIMAESCBCCMAC192: String = "$idPACEECDHIM.3"
        internal const val idPACEECDHIMAESCBCCMAC256: String = "$idPACEECDHIM.4"

        internal const val idPACEECDHCAM: String = "$idPACE.6"
        internal const val idPACEECDHCAMAESCBCCMAC128: String = "$idPACEECDHCAM.2"
        internal const val idPACEECDHCAMAESCBCCMAC192: String = "$idPACEECDHCAM.3"
        internal const val idPACEECDHCAMAESCBCCMAC256: String = "$idPACEECDHCAM.4"

        /**
         * Builds a [SecurityInfo] from one decoded element, or null for anything
         * this library does not implement.
         *
         * ```
         * PACEInfo ::= SEQUENCE {
         *     protocol     OBJECT IDENTIFIER(id-PACE-DH-GM | id-PACE-ECDH-GM | ...),
         *     version      INTEGER,       -- MUST be 2
         *     parameterId  INTEGER OPTIONAL }
         * ```
         *
         * NULL, NOT A THROW, FOR EVERY SHAPE IT DOES NOT RECOGNISE. That is the
         * contract EF.CardAccess needs: a card may advertise Chip Authentication,
         * Terminal Authentication or a protocol written after this library, and
         * none of those is an error — they are simply not PACE. A card that
         * advertises no PACE at all fails later, at [CardError.PACENotSupported],
         * which says what actually went wrong.
         */
        internal fun getInstance(element: ASN1Primitive): SecurityInfo? {
            val sequence = element as? ASN1Sequence ?: return null
            if (sequence.size() < 2) return null
            val identifier = sequence.getObjectAt(0) as? ASN1ObjectIdentifier ?: return null
            val oid = identifier.id
            if (!PACEInfo.checkRequiredIdentifier(oid)) return null

            // -1 for a version that is not a readable INTEGER. Nothing in this
            // library branches on the version; it is reported.
            val version = integerValue(sequence.getObjectAt(1).toASN1Primitive()) ?: -1

            // parameterId is present only when the SEQUENCE has exactly three
            // elements. Two means the card left the domain parameters to the
            // protocol default; four or more is a shape from some other
            // specification and its third element is not a parameter identifier.
            val parameterId = if (sequence.size() == 3) {
                integerValue(sequence.getObjectAt(2).toASN1Primitive())
            } else {
                null
            }
            return PACEInfo(oid, version, parameterId)
        }

        private fun integerValue(node: ASN1Primitive): Int? =
            (node as? ASN1Integer)?.value?.let { if (it.bitLength() < Int.SIZE_BITS) it.toInt() else null }
    }
}

/**
 * The PACE parameters the card advertises, read from EF.CardAccess at run time.
 *
 * **PACE IS PARAMETERISED BY THE CARD, NEVER BY THE PROFILE.** The card says
 * which algorithm applies and the profile may not override it (war-council.yaml).
 * That is the hard line between what is data and what is code, and it is why this
 * type exists at all.
 *
 * ## DIVERGENCE 3 — `getX()` ACCESSORS, DELIBERATELY
 *
 * These stay `getObjectIdentifier()`, `getMappingType()` and so on, on BOTH
 * platforms, rather than becoming idiomatic Swift properties or Kotlin `val`s
 * (docs/API-NAMES.md §5). The names match JMRTD and the predecessor
 * implementation, which is what a reviewer checking this code against BSI
 * TR-03110 will have open beside it. Correspondence with the specification and
 * the twin implementation wins over idiom.
 *
 * **THE TABLES BELOW ARE TR-03110's OWN AND ARE REPRODUCED EXACTLY.** A single
 * wrong row selects the wrong curve or the wrong digest, and PACE then fails on
 * the card rather than in a test.
 *
 * @throws CardError from every accessor and every static converter.
 */
public class PACEInfo(oid: String, public val version: Int, public val parameterId: Int?) : SecurityInfo(oid) {

    override fun getProtocolOIDString(): String = protocolOIDNames[oid] ?: oid

    // NO EXPLICIT `getVersion()`. The twin has one; here the public `version`
    // property ALREADY compiles to `getVersion()` on the JVM, and declaring both
    // is a platform declaration clash. The mirrored name exists — it is just
    // spelled as a property on the Kotlin side, which is the same situation as
    // `oid` and `getObjectIdentifier()` one level up.

    /** @throws CardError.UnsupportedMappingType */
    public fun getMappingType(): PACEMappingType = toMappingType(oid)

    /** @throws CardError.UnsupportedKeyAgreementAlgorithm */
    public fun getKeyAgreementAlgorithm(): String = toKeyAgreementAlgorithm(oid)

    /** @throws CardError.UnsupportedCipherAlgorithm */
    public fun getCipherAlgorithm(): String = toCipherAlgorithm(oid)

    /** @throws CardError.UnsupportedDigestAlgorithm */
    public fun getDigestAlgorithm(): String = toDigestAlgorithm(oid)

    /** @throws CardError.UnsupportedKeyLength */
    public fun getKeyLength(): Int = toKeyLength(oid)

    /** The standardised domain parameter identifier the card named, if any. */
    public fun getDomainId(): Int? = parameterId

    /**
     * The NAME of the domain parameters, as TR-03110's standardised table gives
     * them.
     *
     * SIGNATURE CHANGED FROM THE SCAFFOLD'S `Any`. The twin returns an OpenSSL
     * NID — an integer naming a curve — and the Kotlin equivalent of a NID is the
     * curve's standard NAME. `Any` would have forced every caller to cast to a
     * BouncyCastle type, and no BouncyCastle type may appear in this library's
     * signatures (eidkit-core/build.gradle.kts). A name leaks nothing and says
     * exactly what it is.
     *
     * @throws CardError.UnsupportedDomainParameters
     */
    public fun getParameterSpec(): String = standardisedDomainParameterName(parameterId ?: -1)

    /**
     * The terminal's mapping key pair, drawn from the CSPRNG.
     *
     * spec-cite BSI TR-03110 part 3 3.2.2 — a fresh ephemeral key pair over the
     * domain parameters the object identifier named.
     *
     * RETURNS `Any`, WHICH IS THE KOTLIN SPELLING OF THE TWIN'S `OpaquePointer`.
     * The value is an opaque handle: a caller passes it back and never looks
     * inside it. Naming its real type here would put a BouncyCastle type in a
     * public signature, which this library does not do.
     *
     * @throws CardError.UnsupportedDomainParameters,
     *   CardError.UnsupportedKeyAgreementAlgorithm
     */
    public fun createMappingKey(): Any {
        val algorithm = getKeyAgreementAlgorithm()
        if (algorithm != AGREEMENT_ECDH) {
            // spec-cite BSI TR-03110 part 3 3.2.2 — the finite-field mapping is
            // defined and this library does not implement it. See PACEHandler:
            // finite-field PACE is a DECLARED SCOPE BOUNDARY on both platforms,
            // and a mapping path no target card exercises would be untested code
            // on the most security-sensitive page of the ceremony.
            throw CardError.UnsupportedKeyAgreementAlgorithm(algorithm)
        }
        val name = getParameterSpec()
        Log.pace.debug { "Generating $algorithm mapping key in group $name" }
        return EllipticCurveKeyPair.generate(domainParameters(name))
    }

    /** The BouncyCastle domain parameters of the named curve. Internal, always. */
    internal fun domainParametersForCurve(): ECDomainParameters = domainParameters(getParameterSpec())

    public companion object {
        /**
         * spec-cite BSI TR-03110 part 3 A.2.1 — the standardised domain parameter
         * identifiers. Published, card-independent, and named here so the table
         * below reads as the standard's rather than as digits.
         */
        public const val paramIDGFP1024x160: Int = 0

        public const val paramIDGFP2048x224: Int = 1

        public const val paramIDGFP2048x256: Int = 2

        // spec-cite BSI TR-03110 part 3 A.2.1 — the elliptic-curve half of the
        // same published table.
        public const val paramIDECPNISTP192R1: Int = 8

        public const val paramIDECPBrainpoolP192R1: Int = 9

        // spec-cite BSI TR-03110 part 3 A.2.1 — the published table, row by row.
        public const val paramIDECPNISTP224R1: Int = 10

        public const val paramIDECPBrainpoolP224R1: Int = 11

        public const val paramIDECPNISTP256R1: Int = 12

        // spec-cite BSI TR-03110 part 3 A.2.1 — the identifier the published
        // PACE worked example uses, and the rows around it.
        public const val paramIDECPBrainpoolP256R1: Int = 13

        // spec-cite BSI TR-03110 part 3 A.2.1 — the same published table,
        // continued. These identifiers name curves, not anything on a card.
        public const val paramIDECPBrainpoolP320R1: Int = 14

        public const val paramIDECPNISTP384R1: Int = 15

        public const val paramIDECPBrainpoolP384R1: Int = 16

        // spec-cite BSI TR-03110 part 3 A.2.1 — the last two rows of the
        // published standardised domain parameter table.
        public const val paramIDECPBrainpoolP512R1: Int = 17

        public const val paramIDECPNISTP521R1: Int = 18

        /** DH and ECDH, as TR-03110 names them in its algorithm table. */
        internal const val AGREEMENT_DH: String = "DH"

        internal const val AGREEMENT_ECDH: String = "ECDH"

        internal val allowedIdentifiers: List<String> = listOf(
            idPACEDHGM3DESCBCCBC,
            idPACEDHGMAESCBCCMAC128,
            idPACEDHGMAESCBCCMAC192,
            idPACEDHGMAESCBCCMAC256,
            idPACEDHIM3DESCBCCBC,
            idPACEDHIMAESCBCCMAC128,
            idPACEDHIMAESCBCCMAC192,
            idPACEDHIMAESCBCCMAC256,
            idPACEECDHGM3DESCBCCBC,
            idPACEECDHGMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC192,
            idPACEECDHGMAESCBCCMAC256,
            idPACEECDHIM3DESCBCCBC,
            idPACEECDHIMAESCBCCMAC128,
            idPACEECDHIMAESCBCCMAC192,
            idPACEECDHIMAESCBCCMAC256,
            idPACEECDHCAMAESCBCCMAC128,
            idPACEECDHCAMAESCBCCMAC192,
            idPACEECDHCAMAESCBCCMAC256,
        )

        internal fun checkRequiredIdentifier(oid: String): Boolean = allowedIdentifiers.contains(oid)

        /**
         * spec-cite BSI TR-03110 part 3 A.2.1 — the standardised domain
         * parameters. Identifiers 0 to 2 are the RFC 5114 finite-field groups and
         * 8 to 18 are named elliptic curves; the names below are the ones every
         * cryptographic library knows them by.
         *
         * @throws CardError.UnsupportedDomainParameters for an identifier the
         *   table does not define. Never a default: a wrong curve is a PACE run
         *   that fails on the card with no diagnostic.
         */
        internal fun standardisedDomainParameterName(identifier: Int): String = when (identifier) {
            paramIDGFP1024x160 -> "rfc5114_1024_160"
            paramIDGFP2048x224 -> "rfc5114_2048_224"
            paramIDGFP2048x256 -> "rfc5114_2048_256"
            paramIDECPNISTP192R1 -> "secp192r1"
            paramIDECPBrainpoolP192R1 -> "brainpoolP192r1"
            paramIDECPNISTP224R1 -> "secp224r1"
            paramIDECPBrainpoolP224R1 -> "brainpoolP224r1"
            paramIDECPNISTP256R1 -> "secp256r1"
            paramIDECPBrainpoolP256R1 -> "brainpoolP256r1"
            paramIDECPBrainpoolP320R1 -> "brainpoolP320r1"
            paramIDECPNISTP384R1 -> "secp384r1"
            paramIDECPBrainpoolP384R1 -> "brainpoolP384r1"
            paramIDECPBrainpoolP512R1 -> "brainpoolP512r1"
            paramIDECPNISTP521R1 -> "secp521r1"
            else -> throw CardError.UnsupportedDomainParameters(identifier.toString())
        }

        /**
         * The named curve's parameters, from BouncyCastle's own tables.
         *
         * BOUNCYCASTLE IS THE ONLY PROVIDER THAT SHIPS BRAINPOOL IN PURE JAVA,
         * which is the whole reason it was chosen (war-council.yaml), and
         * TR-03110 makes Brainpool the default domain-parameter family for eID.
         *
         * @throws CardError.UnsupportedDomainParameters when the name is not an
         *   elliptic curve this provider knows — which is what an RFC 5114
         *   finite-field group is.
         */
        internal fun domainParameters(name: String): ECDomainParameters {
            val curve = ECNamedCurveTable.getByName(name)
                ?: throw CardError.UnsupportedDomainParameters(name)
            return ECDomainParameters(curve.curve, curve.g, curve.n, curve.h)
        }

        /**
         * spec-cite BSI TR-03110 part 3 A.1.1 — which mapping the protocol object
         * identifier selects.
         *
         * @throws CardError.UnsupportedMappingType
         */
        internal fun toMappingType(oid: String): PACEMappingType = when (oid) {
            idPACEDHGM3DESCBCCBC, idPACEDHGMAESCBCCMAC128, idPACEDHGMAESCBCCMAC192,
            idPACEDHGMAESCBCCMAC256, idPACEECDHGM3DESCBCCBC, idPACEECDHGMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC192, idPACEECDHGMAESCBCCMAC256,
            -> PACEMappingType.gm

            idPACEDHIM3DESCBCCBC, idPACEDHIMAESCBCCMAC128, idPACEDHIMAESCBCCMAC192,
            idPACEDHIMAESCBCCMAC256, idPACEECDHIM3DESCBCCBC, idPACEECDHIMAESCBCCMAC128,
            idPACEECDHIMAESCBCCMAC192, idPACEECDHIMAESCBCCMAC256,
            -> PACEMappingType.im

            idPACEECDHCAMAESCBCCMAC128, idPACEECDHCAMAESCBCCMAC192, idPACEECDHCAMAESCBCCMAC256,
            -> PACEMappingType.cam

            else -> throw CardError.UnsupportedMappingType(oid)
        }

        /**
         * spec-cite BSI TR-03110 part 3 A.1.1 — DH or ECDH.
         *
         * @throws CardError.UnsupportedKeyAgreementAlgorithm
         */
        internal fun toKeyAgreementAlgorithm(oid: String): String = when (oid) {
            idPACEDHGM3DESCBCCBC, idPACEDHGMAESCBCCMAC128, idPACEDHGMAESCBCCMAC192,
            idPACEDHGMAESCBCCMAC256, idPACEDHIM3DESCBCCBC, idPACEDHIMAESCBCCMAC128,
            idPACEDHIMAESCBCCMAC192, idPACEDHIMAESCBCCMAC256,
            -> AGREEMENT_DH

            idPACEECDHGM3DESCBCCBC, idPACEECDHGMAESCBCCMAC128, idPACEECDHGMAESCBCCMAC192,
            idPACEECDHGMAESCBCCMAC256, idPACEECDHIM3DESCBCCBC, idPACEECDHIMAESCBCCMAC128,
            idPACEECDHIMAESCBCCMAC192, idPACEECDHIMAESCBCCMAC256,
            idPACEECDHCAMAESCBCCMAC128, idPACEECDHCAMAESCBCCMAC192, idPACEECDHCAMAESCBCCMAC256,
            -> AGREEMENT_ECDH

            else -> throw CardError.UnsupportedKeyAgreementAlgorithm(oid)
        }

        /**
         * spec-cite BSI TR-03110 part 3 A.1.1 — DESede or AES.
         *
         * @throws CardError.UnsupportedCipherAlgorithm
         */
        internal fun toCipherAlgorithm(oid: String): String = when (oid) {
            idPACEDHGM3DESCBCCBC, idPACEDHIM3DESCBCCBC,
            idPACEECDHGM3DESCBCCBC, idPACEECDHIM3DESCBCCBC,
            -> "DESede"

            idPACEDHGMAESCBCCMAC128, idPACEDHGMAESCBCCMAC192, idPACEDHGMAESCBCCMAC256,
            idPACEDHIMAESCBCCMAC128, idPACEDHIMAESCBCCMAC192, idPACEDHIMAESCBCCMAC256,
            idPACEECDHGMAESCBCCMAC128, idPACEECDHGMAESCBCCMAC192, idPACEECDHGMAESCBCCMAC256,
            idPACEECDHIMAESCBCCMAC128, idPACEECDHIMAESCBCCMAC192, idPACEECDHIMAESCBCCMAC256,
            idPACEECDHCAMAESCBCCMAC128, idPACEECDHCAMAESCBCCMAC192, idPACEECDHCAMAESCBCCMAC256,
            -> "AES"

            else -> throw CardError.UnsupportedCipherAlgorithm(oid)
        }

        /**
         * spec-cite BSI TR-03110 part 3 A.1.1 — SHA-1 or SHA-256, implied by the
         * cipher and key length and never chosen independently.
         *
         * @throws CardError.UnsupportedDigestAlgorithm
         */
        internal fun toDigestAlgorithm(oid: String): String = when (oid) {
            idPACEDHGM3DESCBCCBC, idPACEDHIM3DESCBCCBC, idPACEECDHGM3DESCBCCBC,
            idPACEECDHIM3DESCBCCBC, idPACEDHGMAESCBCCMAC128, idPACEDHIMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC128, idPACEECDHIMAESCBCCMAC128, idPACEECDHCAMAESCBCCMAC128,
            -> "SHA-1"

            idPACEDHGMAESCBCCMAC192, idPACEDHIMAESCBCCMAC192, idPACEECDHGMAESCBCCMAC192,
            idPACEECDHIMAESCBCCMAC192, idPACEECDHCAMAESCBCCMAC192, idPACEDHGMAESCBCCMAC256,
            idPACEDHIMAESCBCCMAC256, idPACEECDHGMAESCBCCMAC256, idPACEECDHIMAESCBCCMAC256,
            idPACEECDHCAMAESCBCCMAC256,
            -> "SHA-256"

            else -> throw CardError.UnsupportedDigestAlgorithm(oid)
        }

        /**
         * spec-cite BSI TR-03110 part 3 A.1.1 — the key length in bits of the
         * encryption cipher: 128, 192 or 256.
         *
         * @throws CardError.UnsupportedKeyLength
         */
        internal fun toKeyLength(oid: String): Int = when (oid) {
            idPACEDHGM3DESCBCCBC, idPACEDHIM3DESCBCCBC, idPACEECDHGM3DESCBCCBC,
            idPACEECDHIM3DESCBCCBC, idPACEDHGMAESCBCCMAC128, idPACEDHIMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC128, idPACEECDHIMAESCBCCMAC128, idPACEECDHCAMAESCBCCMAC128,
            -> 128

            idPACEDHGMAESCBCCMAC192, idPACEECDHGMAESCBCCMAC192, idPACEDHIMAESCBCCMAC192,
            idPACEECDHIMAESCBCCMAC192, idPACEECDHCAMAESCBCCMAC192,
            -> 192

            idPACEDHGMAESCBCCMAC256, idPACEDHIMAESCBCCMAC256, idPACEECDHGMAESCBCCMAC256,
            idPACEECDHIMAESCBCCMAC256, idPACEECDHCAMAESCBCCMAC256,
            -> 256

            else -> throw CardError.UnsupportedKeyLength(oid, -1)
        }

        /**
         * The specification's readable protocol names, for logging only.
         *
         * A lookup table rather than a nineteen-arm `when`. The pairs are exactly
         * those the twin declares, INCLUDING two upstream typographical slips in
         * the Integrated Mapping entries, preserved so a log line from this
         * library still matches one from the other.
         */
        private val protocolOIDNames: Map<String, String> = mapOf(
            idPACEDHGM3DESCBCCBC to "id-PACE-DH-GM-3DES-CBC-CBC",
            idPACEDHGMAESCBCCMAC128 to "id-PACE-DH-GM-AES-CBC-CMAC-128",
            idPACEDHGMAESCBCCMAC192 to "id-PACE-DH-GM-AES-CBC-CMAC-192",
            idPACEDHGMAESCBCCMAC256 to "id-PACE-DH-GM-AES-CBC-CMAC-256",
            idPACEDHIM3DESCBCCBC to "id-PACE-DH-IM-3DES-CBC-CBC",
            idPACEDHIMAESCBCCMAC128 to "id-PACE-DH-IM-AES-CBC-CMAC-128",
            idPACEDHIMAESCBCCMAC192 to "id-PACE-DH-IM-AES-CBC-CMAC-192",
            idPACEDHIMAESCBCCMAC256 to "id-PACE_DH-IM-AES-CBC-CMAC-256",
            idPACEECDHGM3DESCBCCBC to "id-PACE-ECDH-GM-3DES-CBC-CBC",
            idPACEECDHGMAESCBCCMAC128 to "id-PACE-ECDH-GM-AES-CBC-CMAC-128",
            idPACEECDHGMAESCBCCMAC192 to "id-PACE-ECDH-GM-AES-CBC-CMAC-192",
            idPACEECDHGMAESCBCCMAC256 to "id-PACE-ECDH-GM-AES-CBC-CMAC-256",
            idPACEECDHIM3DESCBCCBC to "id-PACE-ECDH-IM_3DES-CBC-CBC",
            idPACEECDHIMAESCBCCMAC128 to "id-PACE-ECDH-IM-AES-CBC-CMAC-128",
            idPACEECDHIMAESCBCCMAC192 to "id-PACE-ECDH-IM-AES-CBC-CMAC-192",
            idPACEECDHIMAESCBCCMAC256 to "id-PACE-ECDH-IM-AES-CBC-CMAC-256",
            idPACEECDHCAMAESCBCCMAC128 to "id-PACE-ECDH-CAM-AES-CBC-CMAC-128",
            idPACEECDHCAMAESCBCCMAC192 to "id-PACE-ECDH-CAM-AES-CBC-CMAC-192",
            idPACEECDHCAMAESCBCCMAC256 to "id-PACE-ECDH-CAM-AES-CBC-CMAC-256",
        )
    }
}

/**
 * An elliptic-curve key pair over one set of domain parameters.
 *
 * ## DEFECT 2 IS STRUCTURALLY IMPOSSIBLE HERE, AND THAT IS THE POINT
 *
 * The twin's `EC_KEY_dup` copied the mapping PRIVATE SCALAR into the object the
 * mapping returned as DOMAIN PARAMETERS, where it outlived its cleanup by two
 * card round trips. Nothing read it — but a set of domain parameters that carries
 * a private key is not a set of domain parameters.
 *
 * spec-cite BSI TR-03110 part 3 3.4.1 — the output of the mapping is a set of
 * DOMAIN PARAMETERS, not a key. So the mapping returns
 * `org.bouncycastle.crypto.params.ECDomainParameters`, which has no field a
 * scalar could live in, and a key pair is this separate type. **The defect cannot
 * be reintroduced by a copy, because there is nothing to copy it out of.**
 */
internal class EllipticCurveKeyPair(
    val parameters: ECDomainParameters,
    private val scalar: BigInteger,
    val publicPoint: ECPoint,
) {
    /** The uncompressed encoding TR-03110 sends on the wire. */
    val encodedPublicPoint: ByteArray get() = publicPoint.getEncoded(false)

    /**
     * The shared secret with a peer point: the X-COORDINATE ONLY, at the field's
     * full width.
     *
     * spec-cite BSI TR-03110 part 3 3.2.3 — the shared secret of the key
     * agreement is the x-coordinate of the agreed point.
     *
     * The width is fixed to the field size rather than taken from the integer's
     * own magnitude. **A secret whose LENGTH depends on its VALUE is a hazard**: a
     * leading zero octet appears about one run in 256, and a key derivation over
     * a 31-octet seed is a different key from one over the same value in 32. The
     * twin's finite-field mapping carried exactly that bug before its rewrite.
     */
    fun sharedSecret(peer: ECPoint): ByteArray {
        val agreed = peer.multiply(scalar).normalize()
        if (agreed.isInfinity) {
            throw CardError.PACEFailed(PACEStep.keyAgreement, "the agreed point is at infinity")
        }
        val fieldOctets = (parameters.curve.fieldSize + Byte.SIZE_BITS - 1) / Byte.SIZE_BITS
        return BigIntegers.asUnsignedByteArray(fieldOctets, agreed.affineXCoord.toBigInteger())
    }

    /** H = d · P — the mapping secret, which is a POINT and not a coordinate. */
    fun mappingPoint(peer: ECPoint): ECPoint = peer.multiply(scalar).normalize()

    companion object {
        /**
         * A key pair with a scalar drawn from the CSPRNG.
         *
         * spec-cite BSI TR-03110 part 3 3.2.2 and 3.2.3 — both ephemeral private
         * keys are drawn afresh, at random, for every run.
         *
         * The scalar is drawn in [1, n-1], which is the standard's range and
         * excludes the zero scalar a naive modulo would occasionally produce.
         */
        fun generate(parameters: ECDomainParameters): EllipticCurveKeyPair {
            val scalar = BigIntegers.createRandomInRange(
                BigInteger.ONE,
                parameters.n.subtract(BigInteger.ONE),
                SecureRandom(),
            )
            return over(parameters, scalar)
        }

        /**
         * A key pair with a GIVEN scalar, over the parameters IN FORCE.
         *
         * spec-cite BSI TR-03110 part 3 3.2.3 — the ephemeral public key is the
         * private scalar times the generator OF THE DOMAIN PARAMETERS IN FORCE.
         * For the key agreement step those are the MAPPED parameters, so this
         * multiplies `parameters.g` and never the curve's standard generator. A
         * key over the standard generator is on the right curve, of the right
         * length, and fails on every card with no diagnostic.
         */
        fun over(parameters: ECDomainParameters, scalar: BigInteger): EllipticCurveKeyPair =
            EllipticCurveKeyPair(parameters, scalar, parameters.g.multiply(scalar).normalize())
    }
}

/**
 * EF.CardAccess, decoded.
 *
 * ```
 * SecurityInfos ::= SET OF SecurityInfo
 * ```
 *
 * This is the reason PACE stays in code and out of the profile: the cipher,
 * digest, key length, mapping and domain parameters all come from here, at
 * runtime, from the card itself. A profile that duplicated them could only ever
 * contradict the card.
 *
 * DECODED AS REAL DER, WITH BOUNCYCASTLE'S ASN.1 LAYER. iOS deleted an `ASN1Item`
 * / `SimpleASN1DumpParser` pair that scraped the TEXT OpenSSL prints for human
 * readers — meaning an OpenSSL release that reformatted a line could have changed
 * which curve PACE negotiated, silently, because a scrape that finds nothing
 * yields no PACE info rather than an error. **This platform must not grow an
 * equivalent** (docs/API-NAMES.md §8).
 *
 * ## THE CONTAINER IS SPLIT BY HAND AND ITS ELEMENTS ARE DECODED PROPERLY
 *
 * Splitting first, rather than parsing the whole file in one go, buys two
 * behaviours a strict whole-buffer parse would lose:
 *
 *  * **trailing bytes are ignored.** EF.CardAccess is read with READ BINARY, and
 *    a card that pads the file to its allocated size returns that padding. The
 *    parameters PACE needs are all inside the container.
 *  * **an element that cannot be decoded is skipped rather than fatal.** A card
 *    may carry SecurityInfos for protocols this library does not implement, and a
 *    strict parse would let one of those take the PACE parameters down with it.
 *
 * Everything INSIDE an element is still decoded by BouncyCastle. The splitter
 * only measures.
 *
 * @throws CardError
 */
public class CardAccess private constructor(public val securityInfos: List<SecurityInfo>) {

    /** The first PACE security info the card advertised, if any. */
    public val paceInfo: PACEInfo? get() = securityInfos.filterIsInstance<PACEInfo>().firstOrNull()

    public companion object {
        /** @throws CardError.MalformedResponse */
        public fun parse(derEncoded: ByteArray): CardAccess {
            val infos = mutableListOf<SecurityInfo>()
            for (element in securityInfoElements(derEncoded.copyOf())) {
                val node = decodeOrSkip(element) ?: continue
                SecurityInfo.getInstance(node)?.let(infos::add)
            }
            return CardAccess(infos.toList())
        }

        /**
         * One element, decoded, or null if it cannot be.
         *
         * A card may carry a SecurityInfo this library does not implement, and it
         * may carry one encoded in a way DER does not admit. Neither is a reason
         * to lose the PACE parameters that sit beside it.
         */
        private fun decodeOrSkip(element: ByteArray): ASN1Primitive? = try {
            ASN1Primitive.fromByteArray(element)
        } catch (_: IOException) {
            Log.pace.debug { "EF.CardAccess: skipping an unreadable SecurityInfo of ${element.size} bytes" }
            null
        } catch (_: IllegalArgumentException) {
            Log.pace.debug { "EF.CardAccess: skipping an unreadable SecurityInfo of ${element.size} bytes" }
            null
        }

        /** One BER-TLV object: where its contents are, and where the next starts. */
        private class TLVSpan(val tag: Int, val contentStart: Int, val contentEnd: Int)

        /** The encoded bytes of each `SecurityInfo` in the outer container. */
        private fun securityInfoElements(data: ByteArray): List<ByteArray> {
            val outer = readTLV(data, 0)
            // spec-cite ISO/IEC 8825-1 8.1.2 — the universal SET and SEQUENCE
            // tags. The specification says SET. SEQUENCE is accepted because the
            // implementation this replaces accepted it — it took whatever the
            // outermost item was without looking at its type — and narrowing that
            // is a behaviour change no test in this repository can validate. It
            // needs a real card, and the proof ladder puts card proof after this.
            if (outer.tag != UNIVERSAL_SET && outer.tag != UNIVERSAL_SEQUENCE) {
                throw CardError.MalformedResponse("EF.CardAccess is not a SET OF SecurityInfo")
            }
            if (outer.contentEnd < data.size) {
                Log.pace.debug { "EF.CardAccess: ignoring ${data.size - outer.contentEnd} trailing byte(s)" }
            }

            val elements = mutableListOf<ByteArray>()
            var cursor = outer.contentStart
            while (cursor < outer.contentEnd) {
                val element = readTLV(data, cursor)
                // `readTLV` bounds an object against the whole buffer. An element
                // that fits the buffer but overruns the container means the
                // container's own length disagrees with its contents, and taking
                // the overrun would read a neighbour's bytes as PACE parameters.
                if (element.contentEnd > outer.contentEnd) {
                    throw CardError.MalformedResponse(
                        "a SecurityInfo runs past the end of the SET that contains it",
                    )
                }
                elements.add(data.copyOfRange(cursor, element.contentEnd))
                // Every object is at least a tag and a length octet, so the cursor
                // always advances and this cannot spin.
                cursor = element.contentEnd
            }
            return elements
        }

        /**
         * Measures the BER-TLV object starting at [start].
         *
         * TOTAL ON EVERY INPUT: it either returns a span lying entirely inside
         * [data] or throws a typed error. Nothing here indexes without a bound
         * first, because every octet it reads came off a card.
         */
        private fun readTLV(data: ByteArray, start: Int): TLVSpan {
            if (start >= data.size) {
                throw CardError.MalformedResponse("EF.CardAccess ended where a tag was expected")
            }
            val tag = data[start].toInt() and 0xFF
            var cursor = start + 1
            // spec-cite ISO/IEC 8825-1 8.1.2 — the high-tag-number form: the low
            // five bits all set means the tag number continues into the following
            // octets, each with bit 8 set but the last. Nothing in TR-03110's
            // SecurityInfos uses it. It is handled anyway because this function's
            // job is to step OVER an object it does not understand, and it cannot
            // step over what it cannot measure.
            if (tag and HIGH_TAG_NUMBER_MASK == HIGH_TAG_NUMBER_MASK) {
                var more = true
                while (more) {
                    if (cursor >= data.size) {
                        throw CardError.MalformedResponse("EF.CardAccess ended inside a tag")
                    }
                    more = data[cursor].toInt() and CONTINUATION_BIT != 0
                    cursor += 1
                }
            }
            // `asn1Length` rejects the indefinite form and anything needing more
            // than two length octets, which for a file of this kind is not a
            // length but a lie. Its own error is re-reported as a malformed
            // EF.CardAccess: the caller asked this library to read a FILE, and
            // "cannot decode an ASN.1 length" does not say which one.
            val (length, lengthOctets) = try {
                asn1Length(data, from = cursor)
            } catch (_: CardError.CannotDecodeASN1Length) {
                throw CardError.MalformedResponse("EF.CardAccess carries a length this library cannot decode")
            }
            val contentStart = cursor + lengthOctets
            if (contentStart > data.size || data.size - contentStart < length) {
                throw CardError.MalformedResponse(
                    "EF.CardAccess declares $length content bytes that are not there",
                )
            }
            return TLVSpan(tag, contentStart, contentStart + length)
        }

        /** spec-cite ISO/IEC 8825-1 8.1.2 — the universal SET tag. */
        private const val UNIVERSAL_SET = 0x31

        /** spec-cite ISO/IEC 8825-1 8.1.2 — the universal SEQUENCE tag. */
        private const val UNIVERSAL_SEQUENCE = 0x30

        /** spec-cite ISO/IEC 8825-1 8.1.2 — the high-tag-number escape. */
        private const val HIGH_TAG_NUMBER_MASK = 0x1F

        /** spec-cite ISO/IEC 8825-1 8.1.2 — bit 8 continues a multi-octet tag. */
        private const val CONTINUATION_BIT = 0x80
    }
}

/**
 * What PACE needs from the card, so the handler can be driven by a test double.
 *
 * Mirrors `PACEChannel`. `CardSession` satisfies it. Narrow on purpose: PACE must
 * be exercisable against a test double, and it must not be able to reach the rest
 * of the session.
 */
public interface PACEChannel {
    /** MSE:Set AT — announce the protocol, password reference and domain. */
    public suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?)

    /**
     * GENERAL AUTHENTICATE, with the dynamic authentication data unwrapped from
     * its container.
     */
    public suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ByteArray

    /**
     * Install the derived session keys. Called once, on success.
     *
     * KEY MATERIAL, NOT A [SecureMessaging]. The object is built by whoever owns
     * the channel and is never shared; see `SecureMessagingWrapper.install` for
     * the race that shape closes.
     */
    public fun installSecureMessaging(
        algorithm: SecureMessagingAlgorithm,
        ksenc: ByteArray,
        ksmac: ByteArray,
        ssc: ByteArray,
    )
}

/**
 * The PACE ceremony: nonce, mapping, key agreement, mutual authentication.
 *
 * spec-cite BSI TR-03110 part 3 3.2 — the ceremony, in four steps, each one a
 * GENERAL AUTHENTICATE round trip after an MSE:Set AT that announces the
 * protocol, the password reference and the domain parameters:
 *
 * ```
 *   3.2.1  Encrypted Nonce        chip sends z; terminal recovers s = D(K_pi, z)
 *   3.2.2  Map Nonce              both sides derive fresh domain parameters
 *   3.2.3  Key Agreement          ephemeral keys over those parameters
 *   3.2.4  Mutual Authentication  each side MACs the other's public key
 * ```
 *
 * spec-cite BSI TR-03110 part 3 B.11 — the dynamic authentication data object
 * tags each step carries, in the order the four steps use them.
 *
 * ## FINITE-FIELD PACE IS OUT OF SCOPE ON BOTH PLATFORMS
 *
 * The key exchange is elliptic-curve only. A card offering finite-field
 * Diffie-Hellman is rejected with `CardError.PACEFailed(PACEStep.keyExchange,
 * ...)`, **and the reason names the real cause** — the key exchange is implemented
 * for elliptic curves only — rather than blaming key generation, which is what the
 * predecessor's "failed to generate EC key" did to whoever hit it.
 *
 * This is a DECLARED BOUNDARY, not an unfinished branch. TR-03110 makes Brainpool
 * elliptic curves the default for eID, every target card offers them, and a second
 * key-agreement path that no target card exercises would be untested code on the
 * most security-sensitive page of the ceremony.
 *
 * **ONE DIFFERENCE FROM THE TWIN, STATED RATHER THAN HIDDEN.** iOS implements the
 * finite-field MAPPING and refuses two steps later, at the key exchange. This
 * platform refuses at the same NAMED step but detects it before step 2, because
 * implementing a mapping whose only consumer immediately refuses would be exactly
 * the untested branch the boundary exists to avoid. The error a caller sees — the
 * step and the reason — is identical.
 *
 * ## THREAD SAFETY: NOT publishable, deliberately
 *
 * Constructed inside a `withTransport` body, used by one interpreter on one
 * coroutine. Its state describes ONE authenticated session with ONE card.
 *
 * DERIVED FROM AndyQ/NFCPassportReader — see NOTICE.
 *
 * @throws CardError
 */
public class PACEHandler(private val cardAccess: CardAccess, private val channel: PACEChannel) {

    /**
     * Where the two ephemeral private keys come from.
     *
     * INTERNAL, AND THE DEFAULT IS THE ONLY VALUE PRODUCTION EVER SEES. See
     * [PACEPrivateKeySource]: this exists so that the published worked example can
     * be replayed through the REAL ceremony, which is the one part of PACE no
     * known-answer vector could reach.
     */
    internal var privateKeySource: PACEPrivateKeySource = PACEPrivateKeySource.random

    /**
     * K_pi, the password key, for the length of ONE ceremony and no longer.
     *
     * INTERNAL so that its lifetime is observable to a test in this module, and
     * for no other reason: nothing outside the module can read it and nothing
     * inside it writes it but [doPACE]. The iOS twin holds the same property for
     * the same reason and with the same visibility.
     */
    internal var paceKey: ByteArray = byteArrayOf()
        private set

    /**
     * The PACE parameters the card advertised.
     *
     * @throws CardError.PACENotSupported when EF.CardAccess advertised none.
     */
    public val paceInfo: PACEInfo
        get() = cardAccess.paceInfo ?: throw CardError.PACENotSupported

    /**
     * Runs PACE with [password] against the card's [keyReference], and returns the
     * secure messaging session it established.
     *
     * spec-cite BSI TR-03110 part 3 3.2 — the four steps, in order, after
     * MSE:Set AT.
     *
     * Running this a second time over an already-established channel is how
     * card-access-number-then-PIN chaining works: the second run's commands travel
     * inside the first run's secure messaging, and its keys replace them on
     * success.
     *
     * THE SESSION IS INSTALLED ON THE CHANNEL AND NOTHING IS RETURNED, AND THAT
     * CHANGED. It used to be returned as well, "so a caller — or a test — can hold
     * the thing that was installed", which the twin never did. Holding it was the
     * defect: a second reference to the object whose send sequence counter a
     * `SecureMessagingWrapper` exclusively guards is a second way to advance that
     * counter, and the wrapper's exclusion could not see it. The channel is handed
     * KEY MATERIAL now and builds and owns its own session; a test that wants one
     * builds one from the same material, which is what the channel doubles in this
     * repository do.
     *
     * @param password the credential value, as octets. Copied before use.
     * @param keyReference the card's password reference, from the card profile.
     * @throws CardError.PACEFailed and the unsupported-algorithm cases.
     */
    public suspend fun doPACE(password: ByteArray, keyReference: Byte) {
        val info = paceInfo
        Log.pace.information { "Performing PACE with ${info.getProtocolOIDString()}" }
        // spec-cite BSI TR-03110 part 3 A.1.1 — every parameter of the ceremony is
        // implied by the protocol object identifier the chip advertises in
        // EF.CardAccess. None of it is card configuration and none is chosen here;
        // it is READ.
        val oid = info.getObjectIdentifier()
        val domainId = info.getDomainId()
        val mappingType = info.getMappingType()
        val agreementAlgorithm = info.getKeyAgreementAlgorithm()
        val cipherAlgorithm = info.getCipherAlgorithm()
        val keyLength = info.getKeyLength()

        // The declared boundary, refused before anything is sent. See the class
        // documentation for why it is detected here and reported as the key
        // exchange step.
        if (agreementAlgorithm != PACEInfo.AGREEMENT_ECDH) {
            throw CardError.PACEFailed(
                PACEStep.keyExchange,
                "PACE key exchange is implemented for elliptic curves only; " +
                    "this card offers finite-field Diffie-Hellman, which is out of scope",
            )
        }
        // NEITHER INTEGRATED NOR CHIP AUTHENTICATION MAPPING IS IMPLEMENTED, AND
        // BOTH ARE REFUSED BEFORE A SINGLE COMMAND IS SENT.
        //
        // spec-cite BSI TR-03110 part 3 3.4.2 — Integrated Mapping is a distinct
        // mapping and has never been implemented here.
        //
        // spec-cite BSI TR-03110 part 3 3.2.2 and 3.2.4 — Chip Authentication
        // Mapping performs Generic Mapping in step 2 and differs in step 4,
        // where the chip returns encrypted chip-authentication data in DO'8A'
        // ALONGSIDE its authentication token. That data is what CAM exists for:
        // it is the evidence that the chip holds a genuine static key pair, and
        // verifying it is the whole of the difference between CAM and GM.
        //
        // This library does not verify it — step 4 read DO'86' and ignored DO'8A'
        // entirely. So a CAM card was silently run through the GENERIC MAPPING
        // ceremony, secure messaging was installed, and PACE reported SUCCESS,
        // while the one property the card advertised CAM in order to prove had
        // not been checked at all. A protocol that is not implemented must FAIL,
        // not quietly become the weaker one next to it. It is refused here,
        // ahead of MSE:Set AT, so no command is sent under a protocol whose
        // semantics do not exist in this code.
        if (mappingType != PACEMappingType.gm) {
            throw CardError.UnsupportedMappingType(mappingType.name)
        }

        // spec-cite BSI TR-03110 part 3 A.2.3 — K_pi, the password key: the key
        // derivation function at counter three over the password itself.
        val generator = SecureMessagingSessionKeyGenerator()
        paceKey = generator.deriveKey(
            keySeed = password.copyOf(),
            cipherAlgorithm = cipherAlgorithm,
            keyLength = keyLength,
            nonce = null,
            mode = SecureMessagingSessionKeyGenerator.Mode.pace,
            paceKeyReference = keyReference,
        )

        // K_pi IS WIPED THE MOMENT STEP 1 IS PAST, AND AGAIN ON EVERY FAILING
        // PATH. The password key is needed by step 1 and by nothing after it; it
        // used to live for the whole of the rest of the ceremony, through the
        // operation the ceremony was for, and past every error path. The
        // explicit wipe below is the earliest point it can go; the `finally` is
        // the catch-all for everything between the derivation above and here.
        //
        // What wiping does NOT do is written at
        // [io.github.steliyanh.eidkit.core.wipe] and is not softened here: this
        // platform cannot destroy the copies its own runtime made, and it has no
        // deterministic destruction at all. The twin's `defer` and this
        // `finally` are the same measure in two languages.
        try {
            // NEVER log paceKey, the password, or anything derived from them.
            Log.pace.debug {
                "PACE parameters: mapping $mappingType, agreement $agreementAlgorithm, " +
                    "cipher $cipherAlgorithm, key length $keyLength, domain $domainId"
            }

            channel.setAuthenticationTemplate(oid, keyReference, domainId)

            val nonce = doStep1EncryptedNonce(cipherAlgorithm, paceKey)
            wipePasswordKey()

            val mapped = doStep2MapNonce(info, nonce)
            val (terminalKey, chipPublicPoint) = doStep3KeyExchange(mapped)
            val (encKey, macKey) = doStep4MutualAuthentication(
                oid = oid,
                cipherAlgorithm = cipherAlgorithm,
                keyLength = keyLength,
                terminalKey = terminalKey,
                chipPublicPoint = chipPublicPoint,
            )
            paceCompleted(cipherAlgorithm, encKey, macKey)
        } finally {
            wipePasswordKey()
        }
    }

    /** Zeroes K_pi and lets go of it. Safe to call twice; the second is a no-op. */
    private fun wipePasswordKey() {
        paceKey.wipe()
        paceKey = byteArrayOf()
    }

    /**
     * Hashes a challenge with the digest THE CALLER CHOSE, ready to be signed.
     *
     * ## THE DIGEST USED TO COME FROM THE CARD, AND IT WAS SHA-1
     *
     * This used to call
     * [SecureMessagingSessionKeyGenerator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation],
     * which is an ICAO 9303-11 §9.7.1 derivation rule and selects SHA-1 for
     * Triple-DES and for the shortest AES. SHA-1 is entirely correct THERE. It
     * was then used to choose the digest a qualified signing certificate's
     * private half signs, where a collision is a second document with the same
     * signature — a different job with different requirements — so the commonest
     * card configuration in the field signed a SHA-1 digest. The object
     * identifier that drove the choice is read out of EF.CardAccess, so the CARD
     * was choosing the digest its own signature would be checked against.
     *
     * The two are decoupled. Key derivation still follows §9.7.1, unchanged and
     * correctly; the signing digest is a [SigningDigest], which has no SHA-1
     * entry, so the floor is the type rather than a check.
     *
     * @param digest what the signature will be over.
     * @return the digest of [challenge] exactly as passed. Nothing is prepended
     *   and no DigestInfo is constructed here.
     * @throws CardError.UnsupportedDigestAlgorithm, CardError.PACENotSupported
     */
    public fun hashChallenge(challenge: ByteArray, digest: SigningDigest): ByteArray =
        SecureMessagingSessionKeyGenerator().getHash(digest.specName, listOf(challenge.copyOf()))

    // MARK: - Step 1, encrypted nonce

    /**
     * spec-cite BSI TR-03110 part 3 3.2.1 — the chip chooses a random nonce s,
     * enciphers it under K_pi with a ZERO initialisation vector, and sends the
     * result. The terminal recovers s by deciphering.
     * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the block cipher and mode are the
     * ones the protocol object identifier named: Triple-DES or AES, CBC.
     */
    private suspend fun doStep1EncryptedNonce(cipherAlgorithm: String, paceKey: ByteArray): ByteArray {
        Log.pace.debug { "=== PACE step 1 — encrypted nonce ===" }
        val response = channel.generalAuthenticate(ByteArray(0), GENERAL_AUTHENTICATE_LE, isLast = false)
        val encryptedNonce = unwrapDO(TAG_ENCRYPTED_NONCE, response)

        val upper = cipherAlgorithm.uppercase()
        val nonce = when {
            upper == "DESEDE" || upper == "3DES" ->
                tripleDESDecrypt(paceKey, encryptedNonce, ByteArray(DES_BLOCK_SIZE))
            upper.startsWith("AES") ->
                aesDecrypt(paceKey, encryptedNonce, ByteArray(AES_BLOCK_SIZE))
            else -> throw CardError.UnsupportedCipherAlgorithm(cipherAlgorithm)
        }
        // The cipher signals failure with an empty result. A zero-length nonce
        // would map to the group's own generator and the ceremony would carry on
        // to fail two round trips later, on the token, with no diagnostic.
        if (nonce.isEmpty()) {
            throw CardError.PACEFailed(PACEStep.encryptedNonce, "unable to decipher the nonce")
        }
        return nonce
    }

    // MARK: - Step 2, map nonce

    /**
     * Generic Mapping: exchange anonymous Diffie-Hellman public keys, then map.
     *
     * spec-cite BSI TR-03110 part 3 3.2.2 — the terminal sends its mapping public
     * key and the chip answers with its own.
     * spec-cite BSI TR-03110 part 3 3.4.1 — the elliptic-curve Generic Mapping is
     * `G' = s·G + H`, where s is the decrypted nonce and H is the shared secret of
     * an anonymous Diffie-Hellman exchange run for this purpose alone. The curve's
     * field, coefficients, order and cofactor are carried over UNCHANGED; only the
     * base point moves.
     *
     * DEFECT 2. **The result is a set of DOMAIN PARAMETERS and it cannot carry a
     * private scalar** — see [EllipticCurveKeyPair]. The mapping key is a local
     * that goes out of scope here; nothing it holds can outlive this function,
     * which is what the twin's `EC_KEY_dup` failed to guarantee across two card
     * round trips.
     */
    private suspend fun doStep2MapNonce(info: PACEInfo, nonce: ByteArray): ECDomainParameters {
        Log.pace.debug { "=== PACE step 2 — map nonce ===" }
        val standard = info.domainParametersForCurve()
        val mappingKey = mappingKeyPair(standard)

        val response = channel.generalAuthenticate(
            wrapDO(TAG_TERMINAL_MAPPING_DATA, mappingKey.encodedPublicPoint),
            GENERAL_AUTHENTICATE_LE,
            isLast = false,
        )
        val chipMappingPoint = decodePoint(standard, unwrapDO(TAG_CHIP_MAPPING_DATA, response), PACEStep.mapNonce)

        // H, as a POINT. Not the octet string a plain ECDH would give: that is the
        // x-coordinate alone, which is useless here, because the mapping has to
        // ADD H to s·G.
        val h = mappingKey.mappingPoint(chipMappingPoint)
        val s = BigInteger(1, nonce)
        val mappedGenerator = standard.g.multiply(s).add(h).normalize()
        if (mappedGenerator.isInfinity) {
            throw CardError.PACEFailed(PACEStep.mapNonce, "the mapped generator is the point at infinity")
        }
        // The order and the cofactor are carried over TOGETHER and unchanged. The
        // twin's predecessor read them under `||` rather than `&&`, so a failed
        // cofactor read would have installed a ZERO cofactor beside the mapped
        // generator. Here they are fields of one object and cannot be read
        // half-successfully.
        return ECDomainParameters(standard.curve, mappedGenerator, standard.n, standard.h)
    }

    /**
     * The terminal's mapping key pair.
     *
     * spec-cite BSI TR-03110 part 3 3.2.2 — a fresh ephemeral key pair over the
     * domain parameters the object identifier named. The seam may supply the
     * scalar instead; production never does.
     */
    private fun mappingKeyPair(standard: ECDomainParameters): EllipticCurveKeyPair {
        val fixed = privateKeySource.fixedScalar(PACEPrivateKeySource.Role.mapping)
            ?: return EllipticCurveKeyPair.generate(standard)
        return EllipticCurveKeyPair.over(standard, BigInteger(1, fixed))
    }

    // MARK: - Step 3, key agreement

    /**
     * spec-cite BSI TR-03110 part 3 3.2.3 — the terminal sends its ephemeral
     * public key and the chip answers with its own. BOTH keys are over the MAPPED
     * domain parameters from step 2.
     */
    private suspend fun doStep3KeyExchange(mapped: ECDomainParameters): Pair<EllipticCurveKeyPair, ECPoint> {
        Log.pace.debug { "=== PACE step 3 — key agreement ===" }
        val fixed = privateKeySource.fixedScalar(PACEPrivateKeySource.Role.keyAgreement)
        val terminalKey = if (fixed != null) {
            EllipticCurveKeyPair.over(mapped, BigInteger(1, fixed))
        } else {
            EllipticCurveKeyPair.generate(mapped)
        }
        val response = channel.generalAuthenticate(
            wrapDO(TAG_TERMINAL_EPHEMERAL_KEY, terminalKey.encodedPublicPoint),
            GENERAL_AUTHENTICATE_LE,
            isLast = false,
        )
        val chipPoint = decodePoint(mapped, unwrapDO(TAG_CHIP_EPHEMERAL_KEY, response), PACEStep.keyExchange)
        return Pair(terminalKey, chipPoint)
    }

    // MARK: - Step 4, mutual authentication

    /**
     * spec-cite BSI TR-03110 part 3 3.2.4 — each party computes an authentication
     * token over the OTHER party's ephemeral public key under the derived session
     * checksum key. The terminal sends its token and the chip answers with its own.
     * spec-cite BSI TR-03110 part 3 A.2.3 — the session keys are the key
     * derivation function at counters 1 and 2 over the shared secret.
     */
    private suspend fun doStep4MutualAuthentication(
        oid: String,
        cipherAlgorithm: String,
        keyLength: Int,
        terminalKey: EllipticCurveKeyPair,
        chipPublicPoint: ECPoint,
    ): Pair<ByteArray, ByteArray> {
        Log.pace.debug { "=== PACE step 4 — mutual authentication ===" }
        val sharedSecret = terminalKey.sharedSecret(chipPublicPoint)
        val generator = SecureMessagingSessionKeyGenerator()
        val encKey = generator.deriveKey(
            sharedSecret,
            cipherAlgorithm,
            keyLength,
            null,
            SecureMessagingSessionKeyGenerator.Mode.encryption,
            null,
        )
        val macKey = generator.deriveKey(
            sharedSecret,
            cipherAlgorithm,
            keyLength,
            null,
            SecureMessagingSessionKeyGenerator.Mode.mac,
            null,
        )

        // Each party MACs the key it RECEIVED, not the one it sent, which is what
        // makes the exchange mutual: a token can only be produced by someone who
        // holds the session key, and it can only be checked by someone who knows
        // which key the other side sent.
        val terminalToken = generateAuthenticationToken(oid, cipherAlgorithm, chipPublicPoint, macKey)
        val response = channel.generalAuthenticate(
            wrapDO(TAG_TERMINAL_TOKEN, terminalToken),
            GENERAL_AUTHENTICATE_LE,
            isLast = true,
        )

        // §3.2.4 puts the chip's token in its own data object, and for Chip
        // Authentication Mapping the chip's data follows it in another. The
        // predecessor only WARNED on a different tag and then compared whatever it
        // found against the expected token: **a comparison whose subject is
        // unknown is not a check that passed, it is a check that was never
        // defined.** `unwrapDO` throws.
        val chipToken = try {
            unwrapDO(TAG_CHIP_TOKEN, response)
        } catch (_: CardError.InvalidASN1Value) {
            throw CardError.PACEFailed(
                PACEStep.keyAgreement,
                "the card's authentication token is not in the expected data object",
            )
        }
        val expected = generateAuthenticationToken(oid, cipherAlgorithm, terminalKey.publicPoint, macKey)
        // Constant time. An eight-octet checksum over card-supplied data compared
        // against a value chosen by whoever controls the link; an early-exit
        // comparison leaks the expected token one octet at a time and reduces
        // forging the chip's half of the mutual authentication from 2^64 to about
        // 8 x 256 attempts.
        if (!constantTimeEquals(chipToken, expected)) {
            Log.pace.error("Card authentication token mismatch")
            throw CardError.PACEFailed(PACEStep.keyAgreement, "card authentication token mismatch")
        }
        // CHIP AUTHENTICATION MAPPING WOULD READ THE ENCRYPTED CHIP
        // AUTHENTICATION DATA FROM THE NEXT DATA OBJECT HERE, AND DOES NOT.
        // THAT IS WHY CAM IS NOW REFUSED IN `doPACE` RATHER THAN ARRIVING HERE:
        // this line used to be reached by a CAM card, which then completed the
        // Generic Mapping ceremony and was reported as a successful PACE run
        // with the one property CAM exists to establish unchecked.
        return Pair(encKey, macKey)
    }

    /**
     * T = MAC(K_MAC, encoded peer public key), truncated to eight octets.
     *
     * spec-cite BSI TR-03110 part 3 3.4.3 — the authentication token is a message
     * authentication code over the OTHER party's ephemeral public key, encoded as
     * a public key data object, computed under the session checksum key and
     * truncated to its eight leading octets.
     * spec-cite ICAO Doc 9303 part 11 9.8.3.1 — under Triple-DES the checksum is
     * the retail MAC, which takes a whole number of blocks, so the encoded key is
     * padded with ISO/IEC 7816-4 padding method 2 first. AES-CMAC takes any length
     * and is given the encoding unpadded.
     *
     * TRUNCATION IS ONLY VALID DOWNWARDS. A checksum shorter than eight octets
     * means none could be computed; padding one out would MANUFACTURE an
     * authentication token, and a manufactured token compared against the card's is
     * a mutual authentication that authenticates nothing.
     */
    internal fun generateAuthenticationToken(
        oid: String,
        cipherAlgorithm: String,
        publicPoint: ECPoint,
        macKey: ByteArray,
    ): ByteArray {
        val upper = cipherAlgorithm.uppercase()
        val usesTripleDES = upper.startsWith("DESEDE") || upper == "3DES"
        var tokenInput = encodePublicKey(oid, publicPoint)
        if (usesTripleDES) {
            tokenInput = pad(tokenInput, DES_BLOCK_SIZE)
        }
        val algorithm = if (usesTripleDES) SecureMessagingAlgorithm.des else SecureMessagingAlgorithm.aes
        val checksum = mac(algorithm, macKey, tokenInput)
        if (checksum.size < AUTHENTICATION_TOKEN_LENGTH) {
            throw CardError.PACEFailed(
                PACEStep.keyAgreement,
                "authentication token is shorter than $AUTHENTICATION_TOKEN_LENGTH bytes",
            )
        }
        return checksum.copyOfRange(0, AUTHENTICATION_TOKEN_LENGTH)
    }

    /**
     * The public key data object the authentication token is computed over.
     *
     * spec-cite BSI TR-03110 part 3 D.3.4 — the public key data object contains
     * the protocol object identifier and the public key value. **Only the OID and
     * the key value are included when the object is used as a token input**; the
     * domain parameters are not, because both parties already agreed them.
     * spec-cite BSI TR-03110 part 3 D.3 — the tag of the public key value inside
     * the object depends on the key agreement; an elliptic-curve public point
     * carries the point tag.
     */
    internal fun encodePublicKey(oid: String, publicPoint: ECPoint): ByteArray {
        val encodedOid = ASN1ObjectIdentifier(oid).encoded
        val encodedPoint = wrapDO(TAG_EC_PUBLIC_POINT, publicPoint.getEncoded(false))
        return wrapPublicKeyDataObject(encodedOid + encodedPoint)
    }

    /**
     * Establishes secure messaging with the derived keys and a zeroed counter.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.7 — the send sequence counter starts at
     * ZERO, at the width the cipher requires: eight octets for Triple-DES and
     * sixteen for AES. The width belongs to the cipher, not to this call.
     */
    private fun paceCompleted(cipherAlgorithm: String, encKey: ByteArray, macKey: ByteArray) {
        val upper = cipherAlgorithm.uppercase()
        val algorithm = when {
            upper.startsWith("DESEDE") || upper == "3DES" -> {
                Log.pace.information { "Restarting secure messaging with 3DES" }
                SecureMessagingAlgorithm.des
            }
            upper.startsWith("AES") -> {
                Log.pace.information { "Restarting secure messaging with AES" }
                SecureMessagingAlgorithm.aes
            }
            else -> throw CardError.UnsupportedCipherAlgorithm(cipherAlgorithm)
        }
        channel.installSecureMessaging(
            algorithm = algorithm,
            ksenc = encKey,
            ksmac = macKey,
            ssc = SecureMessaging.zeroedCounter(algorithm),
        )
        Log.pace.debug { "PACE succeeded" }
    }

    /**
     * A point a card sent, decoded onto the curve in force.
     *
     * EVERY OCTET CAME OFF A CARD. BouncyCastle validates that the point lies on
     * the curve during decoding, and a point that does not — or one that cannot be
     * read at all — becomes a typed PACE failure at the step that was running,
     * never an exception from the provider.
     */
    private fun decodePoint(parameters: ECDomainParameters, encoded: ByteArray, step: PACEStep): ECPoint {
        val point = try {
            parameters.curve.decodePoint(encoded)
        } catch (_: IllegalArgumentException) {
            throw CardError.PACEFailed(step, "the card sent a public key that is not a point on the curve")
        } catch (_: ArithmeticException) {
            throw CardError.PACEFailed(step, "the card sent a public key that is not a point on the curve")
        }
        if (point.isInfinity || !point.isValid) {
            throw CardError.PACEFailed(step, "the card sent a public key that is not a valid point")
        }
        return point.normalize()
    }

    internal companion object {
        /**
         * spec-cite BSI TR-03110 part 3 B.11 — the dynamic authentication data
         * object tags, in the order the four steps use them. They are the
         * standard's and are identical for every card that implements PACE.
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
         * spec-cite BSI TR-03110 part 3 D.3 — the tag of an elliptic-curve public
         * point inside a public key data object. The same value as the chip's
         * token tag, in a different container; both are the standard's.
         */
        const val TAG_EC_PUBLIC_POINT = 0x86

        /** spec-cite BSI TR-03110 part 3 3.4.3 — the token is eight octets. */
        const val AUTHENTICATION_TOKEN_LENGTH = 8

        /**
         * The expected response length of every GENERAL AUTHENTICATE.
         *
         * spec-cite ISO/IEC 7816-4 5.1 — 256 is the maximum a short Le field can
         * express, which is what a step whose answer length is not known in
         * advance asks for.
         */
        const val GENERAL_AUTHENTICATE_LE = 256

        /**
         * Wraps the public key data object.
         *
         * spec-cite BSI TR-03110 part 3 D.3.4 — the public key data object carries
         * a two-octet application-class tag. `wrapDO` takes a single-octet tag, so
         * the two octets are written here with the BER length between them and the
         * value.
         */
        fun wrapPublicKeyDataObject(value: ByteArray): ByteArray {
            // spec-cite BSI TR-03110 part 3 D.3.4 — the public key data object
            // tag, from the standard's encoding tables.
            val tag = byteArrayOf(0x7F, 0x49)
            return tag + toAsn1Length(value.size) + value
        }
    }
}
