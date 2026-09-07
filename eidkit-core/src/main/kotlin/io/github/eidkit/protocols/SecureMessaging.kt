/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.protocols

import io.github.eidkit.core.CardError
import io.github.eidkit.core.calcHash
import io.github.eidkit.core.hashAlgorithm
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU

/**
 * Derives the session keys PACE and secure messaging use.
 *
 * WRITTEN FROM THE TWO CLAUSES, WHICH ARE THE SAME FUNCTION.
 *
 * spec-cite ICAO Doc 9303 part 11 9.7.1 — the key derivation function.
 * spec-cite BSI TR-03110 part 3 A.2.3 — the same function, stated for PACE.
 *
 * Both documents define ONE function and parameterise it three ways:
 *
 * ```
 *     KDF(K, [r], c) = H(K ‖ [r] ‖ c)
 * ```
 *
 * where H is a digest FIXED BY THE CIPHER — never chosen independently — the
 * counter c is a 32-bit unsigned integer in big-endian order, and the optional r
 * is a nonce that only the AES key-agreement variants supply. The three keys a
 * session needs are the same function at three counters:
 *
 * ```
 *     KSenc = KDF(K, 1)      KSmac = KDF(K, 2)      Kpi = KDF(pi, 3)
 * ```
 *
 * ## DEFECT 9, THE HALF THAT LIVES HERE: THE PARITY ADJUSTMENT
 *
 * spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the Triple-DES derivation does not
 * end at the digest. The sixteen octets are Ka ‖ Kb, the key bundle is
 * Ka ‖ Kb ‖ Ka, and the derivation then ADJUSTS THE PARITY BITS. The twin's
 * predecessor omitted that step, and no ciphertext ever revealed it: DES
 * discards all eight parity bits during key scheduling, so an unadjusted key
 * enciphers identically to its adjusted twin. **What differs is the KEY
 * MATERIAL**, and anything that VALIDATES parity — `DESedeKeySpec.isParityAdjusted`,
 * a hardware security module, some middleware — refuses it at import rather than
 * mis-enciphering with it. The corpus carries both values for exactly this
 * reason: `beforeParityAdjustmentHex` is the digest prefix and `publishedHex` is
 * what ICAO Appendix D prints, and they are not the same octets.
 *
 * ## DEFECT 8: ONE RESOLUTION OF THE CIPHER NAME, AND EVERYTHING AFTER IT TYPED
 *
 * The twin's predecessor selected the cipher by comparing against the Java
 * mnemonic `"DESede"` in FOUR separate places, with a lowercased `hasPrefix("aes")`
 * fallback beside an exact `== "AES-128"`. Cipher selection is the input to a key
 * derivation: a string comparison that admits one spelling and rejects another
 * decides whether a session gets a Triple-DES key or an error, and it decided it
 * four times with four slightly different rules. The strings are still ACCEPTED
 * at the boundary — they come off the card's EF.CardAccess by way of the protocol
 * object identifier, and this library does not choose their spelling — but they
 * are resolved ONCE, into [DerivedKeySpecification], and every step after that is
 * typed.
 *
 * ## THE RETURN TYPE IS OCTETS, NOT `SecretKey`, AND THAT IS A CHANGE
 *
 * The scaffold declared `SecretKey`. It returns `ByteArray` now, mirroring the
 * twin, for three reasons: every consumer of this value is a byte-level
 * primitive that would immediately call `getEncoded()`; constructing a
 * `SecretKeySpec` requires a JCE ALGORITHM NAME STRING, which is precisely the
 * coupling defect 8 is about; and a `SecretKey` implies a provider-managed key
 * object, which this is not. **`ByteArray` is mutable, so every array this class
 * returns is freshly allocated and never a view into anything it kept.**
 *
 * DERIVED FROM AndyQ/NFCPassportReader BY WAY OF JMRTD — see NOTICE. Attribution
 * is RETAINED and that is deliberate and conservative: this file's history
 * contains derived code, and reimplementing it does not retroactively clear the
 * record.
 *
 * @throws CardError
 */
public class SecureMessagingSessionKeyGenerator {

    /**
     * The counter c, which is the ONLY thing distinguishing the three
     * derivations from one another.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.1 — c is 1 for the encryption key, 2
     * for the message authentication key and 3 for the password key.
     *
     * `lowerCamelCase` entries, not `SCREAMING_SNAKE_CASE`, per
     * docs/API-NAMES.md rule 3.
     */
    public enum class Mode { encryption, mac, pace }

    /**
     * KDF(K, [r], c) — the whole derivation, in the order the clause states it.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.1 — the key derivation function.
     * spec-cite BSI TR-03110 part 3 A.2.3 — the same function for PACE.
     *
     * @param keySeed K — the shared secret, or the password octets for
     *   [Mode.pace].
     * @param cipherAlgorithm the cipher's name as EF.CardAccess presents it.
     * @param keyLength the key length in BITS, as the protocol object identifier
     *   implies it.
     * @param nonce r, the optional nonce. Absent for every derivation this
     *   library performs, and present in the signature because the clause
     *   defines the function with it.
     * @param mode the counter c.
     * @param paceKeyReference ACCEPTED AND DELIBERATELY NOT READ.
     *   spec-cite BSI TR-03110 part 3 A.2.3 — the password key is the key
     *   derivation function at counter three over the password ITSELF, and the
     *   password REFERENCE does not appear in the hash input at all. The
     *   published worked example confirms it, and
     *   `SpecKeyDerivationVectorTest.thePasswordReferenceParameterHasNoEffect`
     *   asserts that varying it changes nothing. It is not part of the
     *   derivation and must never become one. It is nullable here where the twin
     *   defaults it to zero, which says the same thing more plainly.
     * @throws CardError.UnsupportedKeyLength, CardError.UnsupportedCipherAlgorithm
     */
    public fun deriveKey(
        keySeed: ByteArray,
        cipherAlgorithm: String,
        keyLength: Int,
        nonce: ByteArray?,
        mode: Mode,
        paceKeyReference: Byte?,
    ): ByteArray {
        val specification = DerivedKeySpecification.resolve(cipherAlgorithm, keyLength)

        // Step 1 — the hash input, K ‖ [r] ‖ c.
        //
        // c is a 32-bit unsigned integer in BIG-ENDIAN order. The counters in
        // use are 1, 2 and 3, so three of its four octets are always zero and a
        // little-endian implementation would produce identical bytes for the low
        // octet and differ only in where it put it — which is to say it would be
        // wrong, and would look right until someone tried counter 256. Written
        // as an explicit four-octet big-endian encoding for that reason.
        val counter = mode.counter
        val input = ByteArray(keySeed.size + (nonce?.size ?: 0) + COUNTER_WIDTH)
        keySeed.copyInto(input)
        nonce?.copyInto(input, keySeed.size)
        var at = keySeed.size + (nonce?.size ?: 0)
        for (shift in (COUNTER_WIDTH - 1) downTo 0) {
            input[at] = (counter shr (shift * Byte.SIZE_BITS)).toByte()
            at += 1
        }

        // Step 2 — H(K ‖ [r] ‖ c), with the digest the CIPHER implies.
        val digest = calcHash(listOf(input), specification.digest)

        // Step 3 — the key material is the LEADING octets of the digest. A
        // digest too short for the requested key would be a disagreement between
        // the two halves of the specification's own table, not something to pad.
        if (digest.size < specification.octetsFromDigest) {
            throw CardError.UnsupportedKeyLength(cipherAlgorithm, keyLength)
        }
        val keyMaterial = digest.copyOfRange(0, specification.octetsFromDigest)

        return when (specification) {
            // spec-cite ICAO Doc 9303 part 11 9.7.1 — the AES derivation ends
            // here. There is no parity step: AES has no parity bits.
            is DerivedKeySpecification.AES -> keyMaterial
            // Step 4, Triple-DES only — assemble the bundle, then adjust parity.
            //
            // spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the sixteen octets are
            // Ka ‖ Kb and the bundle is Ka ‖ Kb ‖ Ka. The bundle is assembled
            // BEFORE the adjustment, not after; it makes no difference, because
            // the adjustment is per-octet and the third block repeats the first,
            // but stating it in the clause's order is the point.
            DerivedKeySpecification.TripleDES ->
                oddParityAdjusted(keyMaterial + keyMaterial.copyOfRange(0, TRIPLE_DES_HALF))
        }
    }

    /**
     * The Triple-DES derivation ICAO 9303 Appendix D uses for Basic Access
     * Control, which is the shape the corpus's `bac-kenc` and `bac-kmac` vectors
     * are stated in.
     */
    public fun deriveKey(keySeed: ByteArray, mode: Mode): ByteArray =
        deriveKey(keySeed, "DESede", TRIPLE_DES_KEY_BITS, null, mode, null)

    /**
     * The digest implied by a cipher and key length, as a NAME.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.1 — the digest is never chosen
     * independently of the cipher.
     *
     * THE NAME IS JAVA-LINEAGE AND IS KEPT ON PURPOSE, on both platforms. It is
     * the clearest remaining tell that this file has a transplanted history, and
     * the name was never the defect — the second, independently drifting rule
     * table behind it was. It is three lines over the typed resolution above now.
     *
     * @throws CardError.UnsupportedCipherAlgorithm, CardError.UnsupportedKeyLength
     */
    public fun inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
        cipherAlgorithm: String,
        keyLength: Int,
    ): String = when (DerivedKeySpecification.resolve(cipherAlgorithm, keyLength).digest) {
        HashAlgorithm.sha1 -> "SHA1"
        HashAlgorithm.sha256 -> "SHA256"
        HashAlgorithm.sha384 -> "SHA384"
        HashAlgorithm.sha512 -> "SHA512"
    }

    /**
     * Hashes the concatenation of [dataElements] with a named digest.
     *
     * Used by `PACEHandler.hashChallenge`, which hashes a challenge with the
     * digest the negotiated cipher implies rather than deriving a key.
     *
     * @throws CardError.UnsupportedDigestAlgorithm
     */
    public fun getHash(algo: String, dataElements: List<ByteArray>): ByteArray {
        val algorithm = hashAlgorithm(algo) ?: throw CardError.UnsupportedDigestAlgorithm(algo)
        return calcHash(dataElements, algorithm)
    }

    /**
     * The cipher and key length, resolved from the spellings a card's
     * EF.CardAccess can present, into the TWO things the derivation actually
     * needs: which digest to run, and how many octets to take from it.
     *
     * spec-cite ICAO Doc 9303 part 11 9.7.1 — the digest and the truncation are
     * BOTH consequences of the cipher and key length. Neither is a parameter a
     * caller may vary, which is why they are computed here and not passed in.
     */
    private sealed class DerivedKeySpecification {
        /** Two-key Triple-DES, the 112- or 128-bit form ICAO derives. */
        data object TripleDES : DerivedKeySpecification()

        /** AES at 128, 192 or 256 bits, carried here as its octet count. */
        class AES(val octets: Int) : DerivedKeySpecification()

        /**
         * spec-cite ICAO Doc 9303 part 11 9.7.1 — SHA-1 for Triple-DES and for
         * AES-128; SHA-256 for AES-192 and AES-256.
         */
        val digest: HashAlgorithm
            get() = when (this) {
                TripleDES -> HashAlgorithm.sha1
                is AES -> if (octets == AES_128_OCTETS) HashAlgorithm.sha1 else HashAlgorithm.sha256
            }

        /**
         * How many LEADING octets of the digest are key material. SHA-1 produces
         * twenty and the 128-bit derivations take sixteen; SHA-256 produces
         * thirty-two and AES-192 takes twenty-four. The remainder is discarded,
         * which is the standard's instruction and not a truncation this code
         * chose.
         */
        val octetsFromDigest: Int
            get() = when (this) {
                TripleDES -> TRIPLE_DES_DIGEST_OCTETS
                is AES -> octets
            }

        companion object {
            /**
             * Resolves the spellings that reach this library from a card.
             *
             * The cipher name arrives as the Java-style mnemonic the standards
             * use in their tables and the protocol object identifiers imply:
             * `DESede` or `3DES` for Triple-DES, `AES` with a separate key
             * length, or the combined `AES-128` / `AES-192` / `AES-256`. All of
             * them are accepted; a name that is neither is an ERROR, not a
             * default.
             */
            fun resolve(cipherName: String, keyLength: Int): DerivedKeySpecification {
                val normalised = cipherName.uppercase()
                if (normalised == "DESEDE" || normalised == "3DES") {
                    // spec-cite ICAO Doc 9303 part 11 9.7.1 — the Triple-DES
                    // derivation is defined for the two-key form only. 112 is
                    // that key's effective strength and 128 its stored width;
                    // both spellings appear in the field and both mean this key.
                    if (keyLength != TRIPLE_DES_EFFECTIVE_BITS && keyLength != TRIPLE_DES_KEY_BITS) {
                        throw CardError.UnsupportedKeyLength(cipherName, keyLength)
                    }
                    return TripleDES
                }
                if (!normalised.startsWith("AES")) {
                    throw CardError.UnsupportedCipherAlgorithm(cipherName)
                }
                // "AES-192" carries its length in its name; "AES" takes the
                // length argument. Where both are present they must not
                // disagree — a card that says one thing twice and differently is
                // a card this library refuses rather than guesses about.
                val suffix = normalised.drop(3).dropWhile { it == '-' || it == '_' }
                val named = if (suffix.isEmpty()) keyLength else (suffix.toIntOrNull() ?: -1)
                if (suffix.isNotEmpty() && named != keyLength) {
                    throw CardError.UnsupportedKeyLength(cipherName, keyLength)
                }
                // spec-cite FIPS PUB 197 5 — AES is keyed at 128, 192 or 256 bits.
                return when (named) {
                    AES_128_BITS -> AES(AES_128_OCTETS)
                    AES_192_BITS -> AES(AES_192_OCTETS)
                    AES_256_BITS -> AES(AES_256_OCTETS)
                    else -> throw CardError.UnsupportedKeyLength(cipherName, keyLength)
                }
            }
        }
    }

    private val Mode.counter: Int
        get() = when (this) {
            Mode.encryption -> 1
            Mode.mac -> 2
            Mode.pace -> 3
        }

    private companion object {
        /** spec-cite ICAO Doc 9303 part 11 9.7.1 — c is a 32-bit big-endian integer. */
        const val COUNTER_WIDTH = 4

        /** spec-cite ICAO Doc 9303 part 11 9.7.1.1 — Ka ‖ Kb, sixteen octets. */
        const val TRIPLE_DES_DIGEST_OCTETS = 16

        /** The half of that the bundle repeats as K3. */
        const val TRIPLE_DES_HALF = 8

        /** The two spellings of the two-key Triple-DES length, in bits. */
        const val TRIPLE_DES_EFFECTIVE_BITS = 112

        const val TRIPLE_DES_KEY_BITS = 128

        /** spec-cite FIPS PUB 197 5 — the three AES key lengths, in bits. */
        const val AES_128_BITS = 128

        const val AES_192_BITS = 192

        const val AES_256_BITS = 256

        /** spec-cite FIPS PUB 197 5 — the same three key lengths, in octets. */
        const val AES_128_OCTETS = 16

        const val AES_192_OCTETS = 24

        const val AES_256_OCTETS = 32

        /**
         * Sets the low bit of every octet so that the octet has ODD parity.
         *
         * spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the Triple-DES derivation
         * ends on a parity adjustment.
         * spec-cite FIPS PUB 46-3 — the low bit of a DES key octet is not key
         * material, it is a parity bit.
         *
         * Mask the parity bit off, then set it if the remaining seven bits have
         * EVEN weight. This is defect 9's first half and it is the only step in
         * the derivation whose omission is invisible in every ciphertext.
         */
        fun oddParityAdjusted(key: ByteArray): ByteArray = ByteArray(key.size) { index ->
            val body = key[index].toInt() and PARITY_BODY_MASK
            if (Integer.bitCount(body) % 2 == 0) (body or 1).toByte() else body.toByte()
        }

        /** Every bit of a DES key octet except its parity bit. */
        const val PARITY_BODY_MASK = 0xFE
    }
}

/**
 * The stateful cipher that protects every command and unprotects every response
 * once PACE has succeeded.
 *
 * ## THIS TYPE MUST NOT CLAIM TO BE SHAREABLE, ON EITHER PLATFORM
 *
 * A DELIBERATE REFUSAL RATHER THAN AN OMISSION (docs/API-NAMES.md §1.1). Locking
 * its fields individually would buy memory safety and advertise a thread safety
 * it would still not have: two overlapping protects would emit commands carrying
 * SSC n+1 and n+2 in an order nobody chose — memory-safe and protocol-dead. **A
 * type that is safe to SHARE but not safe to USE concurrently should not claim
 * the guarantee.** So it does not, and the assertion lands one level up, on
 * `SecureMessagingWrapper`, which is what actually carries it across a boundary.
 *
 * ## THE TIMING ORACLE THIS PORT MUST CLOSE
 *
 * The predecessor's `checkMac` compares with `ByteArray.contentEquals`, which
 * returns on the first differing byte. The checksum it compares is chosen by
 * whoever controls the contactless link. Use
 * `io.github.eidkit.core.constantTimeEquals` here.
 *
 * The predecessor's `checkMac` is otherwise CORRECT and was the reference for
 * the iOS fix: it sliced the COMPUTED checksum where iOS sliced the card's.
 *
 * DERIVED FROM AndyQ/NFCPassportReader — see NOTICE.
 *
 * @throws CardError
 */
public class SecureMessaging internal constructor() {

    /**
     * DELIBERATELY UNTYPED (docs/API-NAMES.md §3.1). Every failure it raises
     * itself is a `CardError`, but its last statement re-encodes through the
     * APDU codec, which raises `TransportError`. Widening would rewrap it.
     * [unprotect] IS typed, because it raises nothing but `CardError`.
     */
    public fun protect(apdu: CommandAPDU): CommandAPDU =
        TODO("Wave 3 — secure messaging lands behind a byte-parity harness")

    /** @throws CardError.SecureMessagingChecksumMismatch and the other SM cases. */
    public fun unprotect(rapdu: ResponseAPDU): ResponseAPDU =
        TODO("Wave 3 — secure messaging lands behind a byte-parity harness")
}
