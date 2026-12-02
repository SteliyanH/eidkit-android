/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

import io.github.steliyanh.eidkit.profile.ProfileError

/**
 * Which step of the PACE ceremony failed. Mirrors `PACEStep`.
 */
public enum class PACEStep {
    setAuthenticationTemplate,
    encryptedNonce,
    mapNonce,
    keyExchange,
    keyAgreement,
    completion,
}

/**
 * Everything the card, the protocol engines or the certificate reader can raise.
 *
 * Mirrors `CardError` in the iOS twin, case for case, with exactly one
 * legitimate difference: iOS has `openSSL(_:)` and this has [BouncyCastle],
 * because the case names the underlying provider (docs/API-NAMES.md §3).
 *
 * NO CODE ON EITHER PLATFORM MAY BRANCH ON AN ERROR'S MESSAGE TEXT. That pattern
 * — `errMsg == "Security status not satisfied"` in the iOS predecessor, a
 * `decodeError()` returning a String in the Android one — is what this taxonomy
 * exists to delete. The messages below are for humans and logs.
 *
 * TYPED THROWS HAS NO KOTLIN EQUIVALENT. Swift 6 writes `throws(CardError)` in
 * the signature and the compiler collects the debt; the JVM has no
 * checked-exception story worth adopting and Kotlin removed the one it had. So
 * this platform expresses the domain map in KDoc `@throws` instead — the one
 * recorded platform difference that cannot be made to disappear
 * (docs/API-NAMES.md §3.1). The MAP ITSELF IS IDENTICAL, including which
 * functions stay deliberately untyped, and including the fact that `EIDReader`
 * can throw all three domains.
 */
public sealed class CardError(message: String) : Exception(message) {

    public class WrongPin(public val attemptsLeft: Int) : CardError("wrong pin, $attemptsLeft attempts left")

    public data object AuthenticationMethodBlocked : CardError("the authentication method is blocked")

    /**
     * The card answered the start of PACE with the PIN by saying the PIN is
     * SUSPENDED: one attempt is left, and the card will not spend it until the
     * holder has proved possession of the card with the CAN.
     *
     * NO PIN WAS SENT. This is raised from MSE:Set AT, before any password
     * reaches the card, so it costs nothing. Supply the CAN as well and run the
     * operation again: a profile that establishes PACE with the CAN before the
     * PIN resumes the PIN, and a successful PIN then resets the counter.
     *
     * It is NOT [WrongPin]. Reporting it as one told the holder their PIN was
     * wrong when the card had not been asked.
     */
    public data object PinSuspended : CardError("the PIN is suspended: supply the CAN and retry")

    public data object ConditionsOfUseNotSatisfied : CardError("conditions of use not satisfied")

    public data object SecurityStatusNotSatisfied : CardError("security status not satisfied")

    public data object FileNotFound : CardError("file not found")

    public data object VerificationFailed : CardError("verification failed")

    /** A status word the loaded profile gave a name of its own. */
    public class ProfileDefined(public val name: String, public val statusWord: StatusWord) :
        CardError("the profile defines status word $statusWord as $name")

    public class UnexpectedStatusWord(public val statusWord: StatusWord) :
        CardError("unexpected status word $statusWord")

    public class MalformedResponse(public val reason: String) : CardError("malformed response: $reason")

    public data object CannotDecodeASN1Length : CardError("cannot decode an ASN.1 length")

    public class InvalidASN1Value(public val expectedTag: Int) :
        CardError("expected ASN.1 tag 0x%02X".format(expectedTag))

    public data object MalformedCertificate : CardError("the certificate cannot be read")

    public class SecureMessagingDataObjectMalformed(public val tag: Int) :
        CardError("malformed secure messaging data object 0x%02X".format(tag))

    public data object SecureMessagingChecksumMismatch : CardError("the secure messaging checksum does not verify")

    public data object SecureMessagingMissingMandatoryObject :
        CardError("a mandatory secure messaging data object is missing")

    public class SecureMessagingWrapFailed(public val reason: String) :
        CardError("secure messaging wrap failed: $reason")

    public class PACEFailed(public val step: PACEStep, public val reason: String) :
        CardError("pace failed at $step: $reason")

    public data object PACENotSupported : CardError("the card does not offer pace")

    public class UnsupportedCipherAlgorithm(public val algorithm: String) :
        CardError("unsupported cipher algorithm $algorithm")

    public class UnsupportedKeyAgreementAlgorithm(public val algorithm: String) :
        CardError("unsupported key agreement algorithm $algorithm")

    public class UnsupportedMappingType(public val mappingType: String) :
        CardError("unsupported pace mapping type $mappingType")

    public class UnsupportedDomainParameters(public val identifier: String) :
        CardError("unsupported domain parameters $identifier")

    public class UnsupportedDigestAlgorithm(public val algorithm: String) :
        CardError("unsupported digest algorithm $algorithm")

    public class UnsupportedKeyLength(public val cipher: String, public val keyLength: Int) :
        CardError("unsupported key length $keyLength for cipher $cipher")

    public class Transport(public val error: TransportError) : CardError("transport: ${error.message}")

    public class Profile(public val error: ProfileError) : CardError("profile: ${error.message}")

    /**
     * The cryptographic provider refused.
     *
     * THE ONE CASE NAME THAT LEGITIMATELY DIFFERS between the two platforms:
     * iOS spells it `openSSL`, because that is what is underneath it there.
     * BouncyCastle is settled for this platform — it is the
     * only provider that ships Brainpool curves in pure Java, and BSI TR-03110
     * makes Brainpool the default domain-parameter family for eID.
     */
    public class BouncyCastle(public val reason: String) : CardError("BouncyCastle: $reason")
}
