/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.protocols

/**
 * The digest a challenge is hashed with BEFORE the card's signing key signs it.
 *
 * ## WHY THIS TYPE EXISTS, AND WHAT IT REPLACED
 *
 * `hashChallenge` used to derive this digest from the PACE cipher, through
 * [SecureMessagingSessionKeyGenerator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation].
 * That rule is ICAO 9303-11 §9.7.1 and it is a DERIVATION rule: it selects SHA-1
 * for Triple-DES and for the shortest AES. SHA-1 is entirely correct THERE — the
 * derivation takes the leading octets of a digest of a shared secret, and
 * collision resistance is not what it needs.
 *
 * It is not correct HERE. The value this produces is signed by a qualified
 * signing certificate's private half, where a collision is a second document
 * with the same signature. On the commonest card configuration in the field the
 * rule selected SHA-1, so a host's signature was over a SHA-1 digest and the
 * host had no way to know.
 *
 * **And the object identifier that drove it comes from EF.CardAccess, which is
 * the untrusted peer.** The card chose the digest its own signature would be
 * checked against.
 *
 * ## THE FLOOR IS THE TYPE, NOT A CHECK
 *
 * There is no `sha1` entry and there will not be one. A floor enforced by a
 * runtime rejection can be argued around, worked around by a spelling, or simply
 * not reached; a floor enforced by the absence of an entry cannot be expressed at
 * all. [SigningDigest] is what a caller may ask for, and SHA-1 is not among the
 * things a caller may ask for.
 *
 * ## WHAT A HOST'S SIGNATURE IS OVER
 *
 * The card signs the digest, selected here, of the UTF-8 octets of the challenge
 * string exactly as the host passed it. Nothing is prepended, no DigestInfo is
 * constructed by this library, and no encoding is applied to the challenge
 * first. A verifier must compute the same digest over the same octets.
 *
 * ## WHY IT IS A PARAMETER AND NOT A PROFILE FIELD
 *
 * A card profile describes the CARD. The digest a signature is over is the
 * HOST's policy — it is what the host's own verifier will check — and it is also
 * the thing this type exists to take out of the hands of untrusted input.
 * Putting it in the profile would hand it back to a file the library treats as
 * data.
 *
 * Entry names are lowerCamelCase, against Kotlin convention and with the twin,
 * for the reason docs/API-NAMES.md gives: an entry name that differs between
 * platforms is one somebody will mistranslate.
 */
public enum class SigningDigest(
    /**
     * The specification spelling this digest is known by, as
     * [SecureMessagingSessionKeyGenerator.getHash] takes it.
     */
    public val specName: String,
    /** The hashing primitive, so nothing has to resolve the name twice. */
    public val hashAlgorithm: HashAlgorithm,
) {
    sha256("SHA256", HashAlgorithm.sha256),
    sha384("SHA384", HashAlgorithm.sha384),
    sha512("SHA512", HashAlgorithm.sha512),
    ;

    public companion object {
        /** The digest a caller gets when it expresses no preference. */
        public val default: SigningDigest = sha256
    }
}
