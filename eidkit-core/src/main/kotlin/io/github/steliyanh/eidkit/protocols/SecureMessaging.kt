/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.protocols

import io.github.steliyanh.eidkit.core.AES_BLOCK_SIZE
import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.DES_BLOCK_SIZE
import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.aesDecrypt
import io.github.steliyanh.eidkit.core.aesECBEncrypt
import io.github.steliyanh.eidkit.core.aesEncrypt
import io.github.steliyanh.eidkit.core.asn1Length
import io.github.steliyanh.eidkit.core.calcHash
import io.github.steliyanh.eidkit.core.constantTimeEquals
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.core.error
import io.github.steliyanh.eidkit.core.hashAlgorithm
import io.github.steliyanh.eidkit.core.mac
import io.github.steliyanh.eidkit.core.pad
import io.github.steliyanh.eidkit.core.tripleDESDecrypt
import io.github.steliyanh.eidkit.core.tripleDESEncrypt
import io.github.steliyanh.eidkit.core.unpad
import io.github.steliyanh.eidkit.core.wrapDO
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU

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
 * ICAO 9303 secure messaging: protecting a command APDU and unprotecting the
 * response.
 *
 * spec-cite ICAO Doc 9303 part 11 9.8 — secure messaging. The data object tags
 * DO'87', DO'97', DO'99' and DO'8E' are the standard's and are identical for
 * every card in the world.
 *
 * WRITTEN FROM §9.8's OWN ORDER — increment the counter, mask and pad the
 * header, build DO'87', build DO'97', compute the checksum over the
 * concatenation, assemble — and each step names the clause it performs.
 *
 * ## THE FIVE DEFECTS OF THE TWIN'S REWRITE THAT LIVE IN THIS FILE
 *
 * Every one of them was invisible while the code "worked", and each is answered
 * at the code that answers it:
 *
 *  * **4.** DO'97' built from the LAST OCTET of Le, against ISO/IEC 7816-4 5.1.
 *    spec-cite ISO/IEC 7816-4 5.1 — a read of 1024 asked the card for 256, and
 *    the checksum covered a description of a command that had not been sent.
 *    See [encodedExpectedLength].
 *  * **5.** the short/extended length form chosen from Le ALONE, so a protected
 *    command carrying more than about 247 octets of data got a short Lc into
 *    which two octets were written — bytes that do not parse as an APDU. See
 *    [assembleProtectedCommand].
 *  * **6.** an Le of zero read as "no Le", dropping the DO'97' that §9.8.4 makes
 *    mandatory when Le is present. spec-cite ISO/IEC 7816-4 5.1 — 0x00 means
 *    256. See [expectedResponseLength].
 *  * **9, second half.** the send sequence counter stored eight octets wide
 *    under AES, where §9.8.7 requires SIXTEEN, so it WRAPPED instead of
 *    carrying. The counter feeds both checksum inputs and both AES
 *    initialisation vectors — seven sites in all — so a wrap repeats every
 *    vector and every checksum input from the start of the session, which is the
 *    one failure a counter exists to prevent. See [counterWidth] and
 *    [incrementedCounter].
 *  * the truncation side of the checksum comparison: the predecessor truncated
 *    the CARD'S checksum and compared it against itself, so under AES — where
 *    the CMAC is sixteen octets and that branch always ran — response integrity
 *    was never verified at all. See [unprotect].
 *
 * ## THE SECURITY PROPERTIES THAT MUST NOT BE TRADED FOR TIDINESS
 *
 *  * no successful response leaves [unprotect] unverified — every malformed path
 *    throws instead of returning a synthesised status word,
 *  * the DO'8E' length is checked as a FORMAT rule before any comparison,
 *  * the comparison is constant-time, over the card's checksum and a locally
 *    computed one, and it is the LOCAL value that is truncated,
 *  * the counter is stored at its cipher's width and carries.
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
 * **`ByteArray` is mutable.** Both session keys and the counter are copied on the
 * way in, so a caller that reuses the buffer it passed cannot change the key a
 * live session is running under; and [sendSequenceCounter] copies on the way out.
 *
 * DERIVED FROM AndyQ/NFCPassportReader — see NOTICE. Attribution is retained
 * conservatively: this file's history contains derived code, and reimplementing
 * it does not retroactively clear the record.
 *
 * @throws CardError
 */
public class SecureMessaging(
    private val algorithm: SecureMessagingAlgorithm,
    ksenc: ByteArray,
    ksmac: ByteArray,
    ssc: ByteArray,
) {
    // THE SESSION KEYS ARE NOT WIPED ON THIS PLATFORM, AND THAT IS A LIMIT
    // RATHER THAN AN OMISSION. The iOS twin zeroes both in a deinitialiser, so
    // their lifetime is the object's; the JVM offers no deterministic
    // destruction, and a finaliser is not one — it may never run, so relying on
    // it would be a guarantee where there is none. What IS held here is the
    // property that makes the exposure bounded and is stated in
    // docs/API-NAMES.md §1.1: a SecureMessaging is built inside a
    // `withTransport` body, used by one interpreter, and dropped when the body
    // returns. It is never stored, never shared and never reused across
    // operations.
    //
    // K_pi, the password key, IS wiped — see PACE.kt — because it is a local
    // whose last use is a statement away, which is the case this platform can
    // actually answer.
    private val ksenc: ByteArray = ksenc.copyOf()
    private val ksmac: ByteArray = ksmac.copyOf()
    private var ssc: ByteArray = normalised(ssc, algorithm)

    /**
     * The cipher's block length, which is also the padding boundary.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — eight octets for Triple-DES,
     * sixteen for AES.
     */
    private val blockSize: Int =
        if (algorithm == SecureMessagingAlgorithm.des) DES_BLOCK_SIZE else AES_BLOCK_SIZE

    /**
     * The counter as it currently stands, at its cipher's width.
     *
     * INTERNAL, AND IT EXISTS BECAUSE THE WIDTH IS OTHERWISE UNOBSERVABLE: a
     * counter that wraps at the eighth octet and one that carries into the ninth
     * produce identical bytes for the first 2^64 exchanges, so no test written
     * against [protect] alone can tell them apart until the boundary. Copied out,
     * because a caller holding the live array could rewrite a session's counter.
     */
    internal val sendSequenceCounter: ByteArray get() = ssc.copyOf()

    // MARK: - Protecting a command

    /**
     * Protects a command APDU, following §9.8.5.1 in its own order.
     *
     * DELIBERATELY UNTYPED (docs/API-NAMES.md §3.1). Every failure it raises
     * itself is a [CardError], but its last statement re-encodes through the APDU
     * codec, which raises `TransportError`. Widening would rewrap it and change
     * the value a caller catches. [unprotect] IS typed, because it raises nothing
     * but [CardError].
     */
    public fun protect(apdu: CommandAPDU): CommandAPDU {
        // Step 1 — §9.8.7. The counter advances before the command is built,
        // because it is the first thing the checksum is computed over.
        ssc = incrementedCounter()

        // Step 2 — §9.8.5.1. Mask the class byte and pad the header.
        val commandHeader = paddedCommandHeader(apdu)

        // Step 3 — §9.8.4 and §9.8.6.1. DO'87' carries the enciphered command
        // data and is present only when the command HAS a data field.
        val commandData = apdu.data
        val do87 = if (commandData != null) buildDO87(commandData) else ByteArray(0)

        // Step 4 — §9.8.4. DO'97' carries the expected response length and is
        // present only when the command has an Le field.
        val expectedLength = expectedResponseLength(apdu)
        val do97 = if (expectedLength != null) buildDO97(expectedLength) else ByteArray(0)

        // Step 5 — §9.8.3. The checksum is over the send sequence counter
        // followed by the padded header and the data objects, the whole
        // concatenation padded again. Named M and N after the specification.
        val m = commandHeader + do87 + do97
        val n = pad(ssc + m, blockSize)
        val do8e = buildDO8E(n)

        // Step 6 — §9.8.5.1. Assemble.
        val protectedAPDU = assembleProtectedCommand(
            header = commandHeader,
            objects = do87 + do97 + do8e,
            expectedLength = expectedLength,
        )
        Log.secureMessaging.debug { "protected APDU is ${protectedAPDU.size} octets" }
        return CommandAPDU.fromRawEncoding(protectedAPDU)
    }

    /**
     * The command header, with secure messaging signalled in the class byte and
     * the four octets padded to a block.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.5.1 — bits b4 and b3 of the class byte
     * indicate secure messaging with a header that is authenticated, and the
     * four-octet header is then padded with ISO/IEC 7816-4 padding method 2.
     *
     * THE MASK IS AN OR, NOT AN ASSIGNMENT. Bit b5 of the class byte is ISO/IEC
     * 7816-4's command-chaining bit and belongs to the command, not to secure
     * messaging. GENERAL AUTHENTICATE sets it on every step of PACE but the last,
     * and overwriting the class byte would silently un-chain them.
     */
    private fun paddedCommandHeader(apdu: CommandAPDU): ByteArray = pad(
        byteArrayOf(
            (apdu.cla.toInt() or SECURE_MESSAGING_CLASS_BITS).toByte(),
            apdu.ins,
            apdu.p1,
            apdu.p2,
        ),
        blockSize,
    )

    /**
     * DO'87' — the enciphered command data.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the command data is padded with
     * ISO/IEC 7816-4 padding method 2 and enciphered under KSenc: Triple-DES in
     * CBC under a zero initialisation vector, or AES in CBC under a vector
     * derived from the counter.
     * spec-cite ICAO Doc 9303 part 11 9.8.4 — the value of DO'87' is the
     * padding-content indicator 0x01 followed by the cryptogram.
     *
     * @throws CardError.SecureMessagingWrapFailed
     */
    private fun buildDO87(commandData: ByteArray): ByteArray {
        val cryptogram = encipher(pad(commandData, blockSize))
        // The cipher signals failure with an empty result. Building a data object
        // around nothing would send the card a well-formed command with no
        // command data in it, and the failure would surface as a status word from
        // an operation that never happened.
        if (cryptogram.isEmpty()) {
            throw CardError.SecureMessagingWrapFailed("unable to encipher the command data")
        }
        // spec-cite ICAO Doc 9303 part 11 9.8.4 — the padding-content indicator
        // that opens the value of DO'87'.
        val value = byteArrayOf(PADDING_CONTENT_INDICATOR) + cryptogram
        return wrapDO(TAG_DO87, value)
    }

    /**
     * DO'97' — the expected response length.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.4 — DO'97' carries the Le field of the
     * unprotected command.
     */
    private fun buildDO97(expectedLength: Int): ByteArray = wrapDO(TAG_DO97, encodedExpectedLength(expectedLength))

    /**
     * DO'8E' — the cryptographic checksum.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum is computed with the
     * algorithm the cipher implies and carried in DO'8E', truncated to eight
     * octets.
     *
     * TRUNCATION IS ONLY VALID DOWNWARDS. A checksum shorter than eight octets
     * means the MAC could not be computed; padding it out would MANUFACTURE a
     * checksum, and sending one is worse than sending none.
     *
     * @throws CardError.SecureMessagingWrapFailed
     */
    private fun buildDO8E(authenticatedData: ByteArray): ByteArray {
        val checksum = mac(algorithm, ksmac, authenticatedData)
        if (checksum.size < CHECKSUM_LENGTH) {
            throw CardError.SecureMessagingWrapFailed("unable to compute the command checksum")
        }
        return wrapDO(TAG_DO8E, checksum.copyOfRange(0, CHECKSUM_LENGTH))
    }

    /**
     * The expected response length of the unprotected command, or null when it
     * carries no Le field at all.
     *
     * DEFECT 6. spec-cite ISO/IEC 7816-4 5.1 — a short Le field of 0x00 means 256
     * octets are expected, and an extended one of 0x0000 means 65536. **Zero is
     * not "expect nothing"**; the encoding cannot express that, and a command
     * that expects nothing simply has no Le field.
     *
     * The twin's predecessor tested `le > 0` and so treated an Le of zero as
     * ABSENT, dropping DO'97' from a command that had asked for the maximum —
     * and §9.8.4 makes DO'97' mandatory when Le is present. [CommandAPDU]
     * deliberately reports a short-form `0x00` as 0 rather than 256, reproducing
     * CoreNFC's own parse on the twin, so THIS is the layer that has to apply the
     * ISO meaning.
     *
     * A NEGATIVE value is the twin's spelling of "no Le field"; here the codec
     * uses `null` for that, and a negative is refused for the same reason.
     */
    private fun expectedResponseLength(apdu: CommandAPDU): Int? {
        val le = apdu.le ?: return null
        if (le < 0) return null
        // spec-cite ISO/IEC 7816-4 5.1 — a short Le of zero means 256.
        return if (le == 0) SHORT_FORM_MAXIMUM_LE else le
    }

    /**
     * The Le value as DO'97' encodes it.
     *
     * DEFECT 4. spec-cite ISO/IEC 7816-4 5.1 — Le is one octet for 1…256, with
     * 0x00 meaning 256, and two octets for larger values, with 0x0000 meaning
     * 65536.
     *
     * spec-cite ISO/IEC 7816-4 5.1 — the twin's predecessor built DO'97' from the
     * LAST OCTET of the length and special-cased only 256 and 65536, so any
     * expected length between 257 and 65535 was silently truncated to its low
     * octet: **a read of 1024 asked the card for 256, and the DO'97' the
     * checksum covered did not describe the command that had been sent.** It is
     * reachable through the public `CardSession.overrideChunkSize`.
     *
     * @throws CardError.SecureMessagingWrapFailed for a length no Le field can
     *   express. A length that cannot be encoded is refused, never wrapped.
     */
    private fun encodedExpectedLength(expectedLength: Int): ByteArray {
        // spec-cite ISO/IEC 7816-4 5.1 — the short and extended Le boundaries and
        // their two "means the maximum" encodings, from the standard's length
        // table and from no card.
        return when {
            expectedLength in 1 until SHORT_FORM_MAXIMUM_LE -> byteArrayOf(expectedLength.toByte())
            expectedLength == SHORT_FORM_MAXIMUM_LE -> byteArrayOf(0)
            expectedLength in (SHORT_FORM_MAXIMUM_LE + 1) until EXTENDED_FORM_MAXIMUM_LE ->
                byteArrayOf((expectedLength shr Byte.SIZE_BITS).toByte(), expectedLength.toByte())
            expectedLength == EXTENDED_FORM_MAXIMUM_LE -> byteArrayOf(0, 0)
            else -> throw CardError.SecureMessagingWrapFailed(
                "an expected length of $expectedLength cannot be encoded in an Le field",
            )
        }
    }

    /**
     * Assembles the protected command APDU.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.5.1 — the protected command carries the
     * masked header, the data objects as its data field, and an Le field. The
     * protected command is ALWAYS a case 4 command: even a plain command that
     * expected nothing back now expects DO'99' and DO'8E', so an Le field is
     * always appended and set to the maximum the chosen form can express.
     *
     * DEFECT 5. spec-cite ISO/IEC 7816-4 5.1 — an APDU uses extended length
     * fields when its data field exceeds 255 octets OR it expects more than 256
     * octets back, and the two length fields cannot take different forms in one
     * APDU. The twin's predecessor decided from the EXPECTED RESPONSE LENGTH
     * alone — `le - 2 > 255` — and never looked at how long the data objects it
     * had just built actually were, so a protected command whose data objects
     * exceeded 255 octets got a SHORT Lc into which two octets were written: a
     * malformed APDU, produced silently, for any command carrying more than about
     * 247 octets of data without a large Le. That is reachable through the public
     * `CardSession.performSecurityOperation`. Reading both also corrects an
     * off-by-one: an expected length of exactly 257 needs the extended form and
     * used to get the short.
     *
     * @throws CardError.SecureMessagingWrapFailed
     */
    private fun assembleProtectedCommand(header: ByteArray, objects: ByteArray, expectedLength: Int?): ByteArray {
        val usesExtendedFields =
            objects.size > SHORT_FORM_MAXIMUM_BODY || (expectedLength ?: 0) > SHORT_FORM_MAXIMUM_LE
        if (objects.size > EXTENDED_FORM_MAXIMUM_BODY) {
            throw CardError.SecureMessagingWrapFailed(
                "the protected data field is ${objects.size} octets, which no Lc field can express",
            )
        }
        val out = ArrayList<Byte>(HEADER_LENGTH + objects.size + EXTENDED_FIELD_WIDTH * 2)
        for (index in 0 until HEADER_LENGTH) out.add(header[index])
        if (usesExtendedFields) {
            // spec-cite ISO/IEC 7816-4 5.1 — the extended Lc is a zero marker
            // followed by two length octets, most significant first.
            out.add(0)
            out.add((objects.size shr Byte.SIZE_BITS).toByte())
            out.add(objects.size.toByte())
        } else {
            out.add(objects.size.toByte())
        }
        objects.forEach(out::add)
        // The Le field of the protected command: the maximum the chosen form can
        // express, written as zero, which is what "as much as it can carry" is
        // spelled as in both forms.
        if (usesExtendedFields) {
            out.add(0)
            out.add(0)
        } else {
            out.add(0)
        }
        return out.toByteArray()
    }

    // MARK: - Unprotecting a response

    /**
     * Unprotects a response APDU, verifying its checksum BEFORE returning
     * anything from it.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.5.2 — the protected response carries an
     * optional DO'87', a mandatory DO'99' holding the processing status, and a
     * mandatory DO'8E' holding the checksum over them.
     *
     * NO SUCCESSFUL RESPONSE LEAVES THIS METHOD UNVERIFIED, AND THAT IS THE WHOLE
     * POINT OF THE THROWS. Two paths in the twin's predecessor returned a
     * synthesised response on a malformed input and jumped clean over the
     * verification: the length guard returned two octets of the BODY as a status
     * word — with a DO'87' present those two octets are anywhere in the body, so
     * the forged status word was attacker-chosen outright, and any operation
     * whose result the caller reads from the status word could be faked — and the
     * DO'99' tag check returned early, again unauthenticated. **Once secure
     * messaging is established there is no such thing as a valid unauthenticated
     * response.**
     *
     * THE STATUS THE CALLER RECEIVES IS THE AUTHENTICATED DO'99', NEVER THE
     * RESPONSE'S OWN OUTER TRAILER, AND A WARNING STATUS IS NOT AN ERROR.
     * spec-cite ISO/IEC 7816-4 5.1.3 — 62xx and 63xx are warnings: the process
     * COMPLETED, and its answer arrives in the same protected shape a success
     * does. See the shape guard below for the defect this paragraph exists to
     * keep dead.
     *
     * @throws CardError.SecureMessagingChecksumMismatch,
     *   CardError.SecureMessagingDataObjectMalformed,
     *   CardError.SecureMessagingMissingMandatoryObject
     */
    public fun unprotect(rapdu: ResponseAPDU): ResponseAPDU {
        ssc = incrementedCounter()

        val body = rapdu.rawEncoding

        // A secure messaging error is reported in the clear, OUTSIDE the channel;
        // pass it straight up rather than trying to verify it.
        //
        // "IN THE CLEAR" IS A SHAPE, NOT A STATUS WORD — AND THE STATUS WORD IS
        // THE TEST THIS GUARD USED TO APPLY. spec-cite ISO/IEC 7816-4 5.1.3 —
        // 62xx and 63xx are WARNINGS: the process completed. 6282 is "end of
        // file reached before reading Ne bytes"; 63Cx is a verification counter
        // with x retries remaining. Both are ANSWERS, and many cards MIRROR the
        // authenticated DO'99' status into the outer, unauthenticated trailer.
        // Requiring the outer trailer to read success therefore routed fully
        // protected, fully verifiable responses AROUND their own verification
        // and handed them up raw: the first real card this library met
        // (2026-09-12, through a host, with both platforms' suites green)
        // answered a signing command with a shorter-than-requested signature
        // under a mirrored warning, and the library discarded it as an
        // unexplained status word. The same test broke every profile
        // statusWords mapping of a warning — a protected 63Cx retry report was
        // never authenticated, never decrypted, never mapped.
        //
        // spec-cite ICAO Doc 9303 part 11 9.8.5.2 — a protected response
        // carries its data objects in the response data field. A response whose
        // data field is EMPTY carries no data object at all, and that — only
        // that — is a secure messaging error reported outside the channel
        // (spec-cite ISO/IEC 7816-4 5.1.3 — 6987 and 6988, the secure messaging
        // failures, which a card cannot report through the channel that just
        // failed). A response that carries ANYTHING in its data field takes the
        // verification path below whatever its outer trailer says, so a status
        // word can never be a way around the checksum.
        if (body.size == STATUS_WORD_LENGTH && !rapdu.statusWord.isSuccess) {
            return rapdu
        }

        // DO'87' — present when the response returns data.
        var do87 = ByteArray(0)
        var cryptogram = ByteArray(0)
        var offset = 0
        if (body.isNotEmpty() && body[0] == TAG_DO87.toByte()) {
            val (valueLength, lengthFieldSize) = try {
                asn1Length(body, from = 1)
            } catch (_: CardError.CannotDecodeASN1Length) {
                throw CardError.SecureMessagingDataObjectMalformed(TAG_DO87)
            }
            offset = 1 + lengthFieldSize
            if (offset >= body.size) {
                throw CardError.SecureMessagingDataObjectMalformed(TAG_DO87)
            }
            // spec-cite ICAO Doc 9303 part 11 9.8.4 — the value of DO'87' begins
            // with the padding-content indicator 0x01.
            if (body[offset] != PADDING_CONTENT_INDICATOR) {
                throw CardError.SecureMessagingDataObjectMalformed(TAG_DO87)
            }
            if (valueLength < 1 || offset + valueLength > body.size) {
                throw CardError.SecureMessagingDataObjectMalformed(TAG_DO87)
            }
            do87 = body.copyOfRange(0, offset + valueLength)
            cryptogram = body.copyOfRange(offset + 1, offset + valueLength)
            offset += valueLength
        }

        // DO'99' — MANDATORY. Past the shape guard above, the response carries
        // a data field, so it is protected and must carry both DO'99' and
        // DO'8E'. The bound leaves at least one octet beyond DO'99' for the
        // DO'8E' tag.
        if (body.size < offset + DO99_LENGTH + 1) {
            Log.secureMessaging.error("protected response is too short to carry DO'99' and DO'8E'")
            throw CardError.SecureMessagingDataObjectMalformed(TAG_DO99)
        }
        val do99 = body.copyOfRange(offset, offset + DO99_LENGTH)
        val sw1 = body[offset + 2]
        val sw2 = body[offset + 3]
        offset += DO99_LENGTH
        // spec-cite ICAO Doc 9303 part 11 9.8.4 — DO'99' is the tag 0x99, a
        // length of two, and the two status octets.
        if (do99[0] != TAG_DO99.toByte() || do99[1] != STATUS_WORD_LENGTH.toByte()) {
            Log.secureMessaging.error("malformed DO'99'")
            throw CardError.SecureMessagingDataObjectMalformed(TAG_DO99)
        }

        // DO'8E' — MANDATORY.
        if (body[offset] != TAG_DO8E.toByte()) {
            throw CardError.SecureMessagingMissingMandatoryObject
        }
        if (offset + 2 > body.size) {
            throw CardError.SecureMessagingDataObjectMalformed(TAG_DO8E)
        }
        val declaredLength = body[offset + 1].toInt() and 0xFF
        // THE LENGTH IS PART OF THE FORMAT, NOT A CONSEQUENCE OF THE COMPARE.
        // §9.8.3 makes the checksum eight octets, for the Triple-DES retail MAC
        // and the truncated AES-CMAC alike. Relying on the constant-time
        // comparison to reject a length mismatch as a side effect left the
        // accepted set undefined — a full sixteen-octet CMAC was waved through —
        // and meant no test could distinguish rejection-for-length from
        // rejection-for-content.
        if (declaredLength != CHECKSUM_LENGTH) {
            Log.secureMessaging.error("DO'8E' is $declaredLength octets; $CHECKSUM_LENGTH required")
            throw CardError.SecureMessagingDataObjectMalformed(TAG_DO8E)
        }
        // NOTHING MAY FOLLOW THE CHECKSUM, AND THIS USED TO BE A `>` BOUND.
        //
        // spec-cite ICAO Doc 9303 part 11 9.8.5.2 — the protected response is
        // DO'87' (optional), DO'99', DO'8E', and then the response's own status
        // word. DO'8E' is the LAST data object; the standard leaves no room
        // after it.
        //
        // With a bound rather than an equality, anything appended after the
        // checksum was silently discarded. The checksum covers the counter,
        // DO'87' and DO'99' only, so those trailing octets were authenticated by
        // nothing, and "everything after the authenticated region is dropped"
        // and "the response is authenticated" cannot both be true of the same
        // bytes. Length is the only thing that tells them apart, so length is
        // checked.
        //
        // The comparison is against `body.size - 2`: `body` is the data field
        // FOLLOWED BY the two status octets, and those two are the outer,
        // unauthenticated status word, which sits OUTSIDE the checksum's
        // coverage. The status the caller receives is DO'99''s, which is inside
        // it — see the note at the return.
        if (offset + 2 + declaredLength != body.size - STATUS_WORD_LENGTH) {
            Log.secureMessaging.error("data follows DO'8E' in a protected response")
            throw CardError.SecureMessagingDataObjectMalformed(TAG_DO8E)
        }
        val cardChecksum = body.copyOfRange(offset + 2, offset + 2 + declaredLength)

        // spec-cite ICAO Doc 9303 part 11 9.8.3 — the response checksum is
        // computed over the counter followed by DO'87' and DO'99', padded.
        val authenticated = pad(ssc + do87 + do99, blockSize)
        val computed = mac(algorithm, ksmac, authenticated)
        // TRUNCATION BELONGS ON THE LOCALLY COMPUTED VALUE. The twin's
        // predecessor truncated the CARD'S checksum and compared it against
        // itself, so under AES — where the CMAC is sixteen octets and that branch
        // always ran — response integrity was never verified at all. The card's
        // checksum is EVIDENCE and is never rewritten.
        if (computed.size < CHECKSUM_LENGTH) {
            Log.secureMessaging.error("unable to compute the response checksum")
            throw CardError.SecureMessagingChecksumMismatch
        }
        val expected = computed.copyOfRange(0, CHECKSUM_LENGTH)
        // Constant time: the card's checksum is attacker-influenced and an
        // early-exit comparison leaks the expected value one octet at a time,
        // reducing a forgery from 2^64 to roughly 8 x 256 trials. This is the
        // open item `constantTimeEquals` was written before anything used it for.
        if (!constantTimeEquals(cardChecksum, expected)) {
            Log.secureMessaging.error("response checksum mismatch")
            throw CardError.SecureMessagingChecksumMismatch
        }

        // Only NOW, with the response authenticated, is any of it decoded.
        var data = ByteArray(0)
        if (cryptogram.isNotEmpty()) {
            val plaintext = decipher(cryptogram)
            if (plaintext.isEmpty()) {
                throw CardError.SecureMessagingWrapFailed("unable to decipher the response data")
            }
            data = unpad(plaintext)
        }
        // THE STATUS RETURNED IS THE AUTHENTICATED DO'99', AND A DISAGREEING
        // OUTER TRAILER IS DELIBERATELY NOT A REFUSAL. The outer status word
        // sits outside DO'8E''s coverage, so whoever holds the link can rewrite
        // it freely; refusing on a mismatch would hand those two
        // unauthenticated octets a veto over a response whose every
        // authenticated octet verified — a denial anyone on the link could
        // trigger, and a library whose behaviour depends on bytes the checksum
        // does not cover. Nothing binds the two anywhere: spec-cite ICAO Doc
        // 9303 part 11 9.8.5.2 puts the processing status in DO'99' and says
        // nothing about the outer trailer, and conformant cards both mirror the
        // inner status outward and answer a flat success outside. So once the
        // checksum verifies, the outer trailer is not read at all.
        return ResponseAPDU(data, sw1, sw2)
    }

    // MARK: - The counter, the cipher, and the vector it takes

    /**
     * Increments the send sequence counter, carrying across its FULL width.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.7 — the counter is incremented before
     * every command and before every response.
     *
     * DEFECT 9, SECOND HALF. It increments THE STORED OCTETS. Folding it into a
     * 64-bit integer is an eight-octet counter whatever the cipher: under AES the
     * upper half of the sixteen-octet field can never be reached, and at 2^64
     * exchanges the counter returns to zero instead of carrying — repeating every
     * initialisation vector and every checksum input from the start of the
     * session. Kotlin makes that fold the obvious spelling, which is why it is
     * named here rather than merely avoided.
     */
    private fun incrementedCounter(): ByteArray {
        val counter = ssc.copyOf()
        for (index in counter.indices.reversed()) {
            val sum = (counter[index].toInt() and 0xFF) + 1
            counter[index] = sum.toByte()
            if (sum <= 0xFF) break
        }
        return counter
    }

    /**
     * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — under Triple-DES the
     * initialisation vector is zero; under AES it is the send sequence counter
     * enciphered in ECB mode under KSenc.
     *
     * The counter is already the sixteen octets §9.8.7 requires and is NOT
     * widened here. It used to be stored eight octets wide and zero-extended at
     * each point of use, which is where the wrapping counter came from.
     */
    private fun initialisationVector(): ByteArray = if (algorithm == SecureMessagingAlgorithm.des) {
        ByteArray(DES_BLOCK_SIZE)
    } else {
        aesECBEncrypt(ksenc, ssc)
    }

    private fun encipher(paddedData: ByteArray): ByteArray = when (algorithm) {
        SecureMessagingAlgorithm.des -> tripleDESEncrypt(ksenc, paddedData, initialisationVector())
        SecureMessagingAlgorithm.aes -> aesEncrypt(ksenc, paddedData, initialisationVector())
    }

    private fun decipher(cryptogram: ByteArray): ByteArray = when (algorithm) {
        SecureMessagingAlgorithm.des -> tripleDESDecrypt(ksenc, cryptogram, initialisationVector())
        SecureMessagingAlgorithm.aes -> aesDecrypt(ksenc, cryptogram, initialisationVector())
    }

    public companion object {
        /**
         * The length of the DO'8E' cryptographic checksum, in octets.
         *
         * spec-cite ICAO Doc 9303 part 11 9.8.3 — eight, for the Triple-DES
         * retail MAC whose output is already eight and for the AES-CMAC that is
         * truncated to it. It is a constant of the FORMAT, not a preference.
         */
        internal const val CHECKSUM_LENGTH: Int = 8

        /**
         * The width of the send sequence counter, in octets.
         *
         * spec-cite ICAO Doc 9303 part 11 9.8.7 — eight octets for Triple-DES,
         * SIXTEEN for AES. The counter is stored at this width and the increment
         * carries across all of it, so the field wraps where the standard says it
         * wraps and nowhere earlier.
         */
        internal fun counterWidth(algorithm: SecureMessagingAlgorithm): Int =
            if (algorithm == SecureMessagingAlgorithm.des) DES_BLOCK_SIZE else AES_BLOCK_SIZE

        /**
         * The counter a session starts from when PACE completes: zero, at the
         * width the cipher requires. spec-cite ICAO Doc 9303 part 11 9.8.7.
         */
        public fun zeroedCounter(algorithm: SecureMessagingAlgorithm): ByteArray = ByteArray(counterWidth(algorithm))

        /**
         * Brings a caller-supplied counter to the width its cipher specifies.
         *
         * A short value is a big-endian number and is zero-extended on the LEFT;
         * a value wider than the field keeps its low-order octets. Callers that
         * want the starting value should ask [zeroedCounter] for it rather than
         * assume a width.
         */
        private fun normalised(counter: ByteArray, algorithm: SecureMessagingAlgorithm): ByteArray {
            val width = counterWidth(algorithm)
            return when {
                counter.size == width -> counter.copyOf()
                counter.size > width -> counter.copyOfRange(counter.size - width, counter.size)
                else -> ByteArray(width - counter.size) + counter
            }
        }

        /** CLA, INS, P1, P2. */
        private const val HEADER_LENGTH = 4

        /**
         * spec-cite ICAO Doc 9303 part 11 9.8.5.1 — bits b4 and b3 of the class
         * byte signal secure messaging with an authenticated header. An OR, so
         * the command-chaining bit b5 survives.
         */
        private const val SECURE_MESSAGING_CLASS_BITS = 0x0C

        /**
         * spec-cite ICAO Doc 9303 part 11 9.8.4 — the four secure messaging data
         * object tags, and the padding-content indicator that opens DO'87'. All
         * five are the standard's and are identical for every ISO 7816 card.
         */
        private const val TAG_DO87 = 0x87

        private const val TAG_DO97 = 0x97

        private const val TAG_DO99 = 0x99

        /** spec-cite ICAO Doc 9303 part 11 9.8.4 — the checksum data object tag. */
        private const val TAG_DO8E = 0x8E

        /**
         * spec-cite ICAO Doc 9303 part 11 9.8.4 — the padding-content indicator
         * that opens the value of DO'87'.
         */
        private const val PADDING_CONTENT_INDICATOR: Byte = 0x01

        /** DO'99' is a tag, a length of two, and two status octets. */
        private const val DO99_LENGTH = 4

        /** spec-cite ISO/IEC 7816-4 5.1 — a status word is two octets. */
        private const val STATUS_WORD_LENGTH = 2

        /** spec-cite ISO/IEC 7816-4 5.1 — the short and extended field limits. */
        private const val SHORT_FORM_MAXIMUM_BODY = 255

        private const val SHORT_FORM_MAXIMUM_LE = 256

        private const val EXTENDED_FORM_MAXIMUM_BODY = 0xFFFF

        private const val EXTENDED_FORM_MAXIMUM_LE = 65536

        /** The zero marker plus two length octets. */
        private const val EXTENDED_FIELD_WIDTH = 3
    }
}
