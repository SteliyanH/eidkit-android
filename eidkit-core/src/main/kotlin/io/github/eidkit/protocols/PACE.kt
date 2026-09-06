/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.protocols

import io.github.eidkit.core.CardError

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
 * DERIVED FROM AndyQ/NFCPassportReader BY WAY OF JMRTD — see NOTICE. The object
 * identifier constant names in the predecessor of this file are JMRTD's, letter
 * for letter, and the attribution for them is restored in this repository before
 * anything is pushed.
 */
public open class SecurityInfo protected constructor() {
    public companion object
}

/**
 * The PACE parameters the card advertises, read from EF.CardAccess at run time.
 *
 * **PACE IS PARAMETERISED BY THE CARD, NEVER BY THE PROFILE.** The card says
 * which algorithm applies and the profile may not override it (war-council.yaml).
 * That is the hard line between what is data and what is code, and it is why
 * this type exists at all.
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
 * @throws CardError from every accessor and every static converter.
 */
public class PACEInfo(public val oid: String, public val version: Int, public val parameterId: Int?) : SecurityInfo() {

    public fun getObjectIdentifier(): String = oid

    public fun getProtocolOIDString(): String = TODO("Wave 3 — pace lands behind a byte-parity harness")

    public fun getMappingType(): PACEMappingType = TODO("Wave 3 — pace lands behind a byte-parity harness")

    public fun getKeyAgreementAlgorithm(): String = TODO("Wave 3 — pace lands behind a byte-parity harness")

    public fun getCipherAlgorithm(): String = TODO("Wave 3 — pace lands behind a byte-parity harness")

    public fun getDigestAlgorithm(): String = TODO("Wave 3 — pace lands behind a byte-parity harness")

    public fun getKeyLength(): Int = TODO("Wave 3 — pace lands behind a byte-parity harness")

    public fun getDomainId(): Int? = parameterId

    public fun getParameterSpec(): Any = TODO("Wave 3 — pace lands behind a byte-parity harness")

    public fun createMappingKey(): Any = TODO("Wave 3 — pace lands behind a byte-parity harness")
}

/**
 * EF.CardAccess, decoded.
 *
 * DECODED AS REAL DER, WITH BOUNCYCASTLE'S ASN.1 LAYER. iOS deleted an
 * `ASN1Item` / `SimpleASN1DumpParser` pair that scraped the TEXT OpenSSL prints
 * for human readers — meaning an OpenSSL release that reformatted a line could
 * have changed which curve PACE negotiated. **This platform must not grow an
 * equivalent** (docs/API-NAMES.md §8). The predecessor's `ASN1CardDumbParser`
 * already decodes DER properly and is the better starting point.
 *
 * @throws CardError
 */
public class CardAccess private constructor(public val securityInfos: List<SecurityInfo>) {
    public companion object {
        /** @throws CardError.MalformedResponse */
        public fun parse(derEncoded: ByteArray): CardAccess =
            TODO("Wave 3 — EF.CardAccess decoding lands behind a byte-parity harness")
    }
}

/**
 * What PACE needs from the card, so the handler can be driven by a test double.
 *
 * Mirrors `PACEChannel`. `CardSession` satisfies it.
 */
public interface PACEChannel {
    public suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?)

    public suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ByteArray

    public fun installSecureMessaging(secureMessaging: SecureMessaging)
}

/**
 * The PACE ceremony: nonce, mapping, key agreement, mutual authentication.
 *
 * ## FINITE-FIELD PACE IS OUT OF SCOPE ON BOTH PLATFORMS
 *
 * The key exchange is elliptic-curve only. A card offering finite-field
 * Diffie-Hellman is rejected at the key-exchange step with
 * `CardError.PACEFailed(PACEStep.keyExchange, ...)`, **and the reason names the
 * real cause** — the key exchange is implemented for elliptic curves only —
 * rather than blaming key generation, which is what the predecessor's "failed to
 * generate EC key" did to whoever hit it.
 *
 * This is a DECLARED BOUNDARY, not an unfinished branch. BSI TR-03110 makes
 * Brainpool elliptic curves the default for eID, every target card offers them,
 * and a second key-agreement path that no target card exercises would be
 * untested code on the most security-sensitive page of the ceremony. **This
 * platform must make the same declaration and must not implement it "for
 * symmetry."** If a real card ever needs it, it is new work on both platforms
 * with its own known-answer vectors.
 *
 * The finite-field MAPPING is a different thing and IS in scope.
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
    /** @throws CardError.PACEFailed */
    public suspend fun doPACE(password: ByteArray, keyReference: Byte): SecureMessaging =
        TODO("Wave 3 — pace lands behind a byte-parity harness against the predecessor")

    /** @throws CardError */
    public fun hashChallenge(challenge: ByteArray): ByteArray = TODO("Wave 3 — challenge hashing lands with pace")
}
