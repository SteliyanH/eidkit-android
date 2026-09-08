/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.macs.CMac
import org.bouncycastle.crypto.params.KeyParameter

/**
 * The two cryptographic checksums ICAO 9303 secure messaging is defined over.
 *
 * WRITTEN FROM THE CLAUSE TEXT. The retail MAC below is ISO/IEC 9797-1 clause
 * 7.3 decomposed into its three named stages, and the variable names are the
 * standard's.
 *
 * THE RESULT IS RETURNED UNTRUNCATED. Truncation to eight octets is the
 * CALLER's step, because the two callers that need it — the DO'8E' checksum data
 * object and the PACE authentication token — cite different clauses for it, and
 * one of them must see the full-width value in order to REJECT a short one.
 * Truncating here would have made that impossible, and it is how the twin's
 * predecessor came to compare a card's checksum against itself.
 *
 * AN EMPTY ARRAY MEANS NO CHECKSUM COULD BE COMPUTED, and every call site treats
 * a short or empty result as a failure and refuses to continue. Padding a short
 * checksum out to length would MANUFACTURE one, and sending a manufactured
 * checksum is worse than sending none.
 */

/**
 * The checksum secure messaging applies, selected by the negotiated cipher.
 *
 * spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum algorithm is FIXED by the
 * secure messaging cipher: the retail MAC for Triple-DES, AES-CMAC for AES. It
 * is not negotiated separately and no caller may vary it.
 */
internal fun mac(algorithm: SecureMessagingAlgorithm, key: ByteArray, msg: ByteArray): ByteArray = when (algorithm) {
    SecureMessagingAlgorithm.des -> desMAC(key, msg)
    SecureMessagingAlgorithm.aes -> aesMAC(key, msg)
}

/**
 * ISO/IEC 9797-1 MAC algorithm 3 with DES — the "retail MAC".
 *
 * spec-cite ICAO Doc 9303 part 11 9.8.3.1 — the cryptographic checksum for
 * Triple-DES secure messaging is ISO/IEC 9797-1 MAC algorithm 3 with block
 * cipher DES, a zero initial value and padding method 2.
 *
 * Written from ISO/IEC 9797-1 clause 7.3, which decomposes into three named
 * stages:
 *
 *  1. **SPLIT** (clause 6.1). The padded data D is divided into q blocks
 *     D_1 … D_q of the block length n = 8 octets. The standard requires the
 *     input to be a whole number of blocks; applying padding method 2 is the
 *     CALLER's step, because secure messaging pads a concatenation this function
 *     never sees.
 *  2. **ITERATION** (clause 6.2). H_0 = 0^n, and H_i = e_K(D_i XOR H_(i-1)) —
 *     a CBC chain under the LEFT key half with a zero initial value.
 *  3. **OUTPUT TRANSFORMATION 3** (clause 6.4). MAC = e_K(d_K'(H_q)), where K is
 *     the left half of the key and K' the right half. Together with stage 2 this
 *     is the encrypt-decrypt-encrypt that makes the retail MAC a Triple-DES
 *     computation on its FINAL block and a single-DES computation on every block
 *     before it — which is the entire reason the algorithm exists, and the
 *     reason it must not be spelled as one 3DES-CBC pass.
 *
 * ## DEFECT 3, AND IT IS ANSWERED BY THE TWO PRECONDITIONS
 *
 * The twin's predecessor computed `msg.count / 8` blocks and DROPPED THE
 * REMAINDER: a checksum over a PREFIX of the message, reported as a checksum
 * over the message. Below one block it computed nothing and returned
 * `e_K(d_K'(0^64))` — a message-INDEPENDENT constant. A checksum that silently
 * ignores its input is not a checksum. Both preconditions below are refusals,
 * not corrections: this function does not pad, because padding here would hide
 * a caller that forgot to.
 *
 * @param key K ‖ K', at least sixteen octets. A 24-octet key from the ICAO
 *   derivation is accepted and its third block ignored, which is correct — the
 *   third block of a two-key Triple-DES key repeats the first, and algorithm 3
 *   takes exactly two.
 * @param msg the data D, ALREADY PADDED to a multiple of eight octets.
 * @return the eight-octet checksum, or an empty array when the input does not
 *   satisfy the standard's preconditions.
 */
internal fun desMAC(key: ByteArray, msg: ByteArray): ByteArray {
    // ISO/IEC 9797-1 7.3 — algorithm 3 is keyed with TWO block cipher keys.
    // Anything shorter cannot be split into K and K'.
    if (key.size < RETAIL_MAC_KEY_LENGTH) {
        Log.secureMessaging.error("retail MAC called with a ${key.size}-octet key; $RETAIL_MAC_KEY_LENGTH required")
        return ByteArray(0)
    }
    // ISO/IEC 9797-1 6.1 — the padded data is a whole number of blocks.
    if (msg.isEmpty() || msg.size % DES_BLOCK_SIZE != 0) {
        Log.secureMessaging.error("retail MAC called with ${msg.size} octets; a positive multiple of 8 required")
        return ByteArray(0)
    }

    // Named K and K' after the standard.
    val keyLeft = key.copyOfRange(0, DES_BLOCK_SIZE)
    val keyRight = key.copyOfRange(DES_BLOCK_SIZE, RETAIL_MAC_KEY_LENGTH)

    // Stage 2 — the iteration. H_0 = 0^n; H_i = e_K(D_i XOR H_(i-1)).
    // Spelled as an explicit XOR followed by a single-block ECB encipherment
    // rather than handed to a CBC mode, because that is what clause 6.2 says and
    // because the next stage needs H_q itself, not a ciphertext stream.
    var h = ByteArray(DES_BLOCK_SIZE)
    var start = 0
    while (start < msg.size) {
        val block = msg.copyOfRange(start, start + DES_BLOCK_SIZE)
        val enciphered = desEncrypt(key = keyLeft, message = xor(block, h), iv = null, ecb = true)
        if (enciphered.size != DES_BLOCK_SIZE) {
            Log.secureMessaging.error("retail MAC iteration failed to encipher a block")
            return ByteArray(0)
        }
        h = enciphered
        start += DES_BLOCK_SIZE
    }

    // Stage 3 — output transformation 3. MAC = e_K(d_K'(H_q)).
    val deciphered = desDecrypt(key = keyRight, message = h, iv = null, ecb = true)
    if (deciphered.size != DES_BLOCK_SIZE) {
        Log.secureMessaging.error("retail MAC output transformation failed to decipher")
        return ByteArray(0)
    }
    val checksum = desEncrypt(key = keyLeft, message = deciphered, iv = null, ecb = true)
    if (checksum.size != DES_BLOCK_SIZE) {
        Log.secureMessaging.error("retail MAC output transformation failed to encipher")
        return ByteArray(0)
    }
    return checksum
}

/**
 * AES-CMAC, the checksum AES secure messaging and PACE are defined over.
 *
 * spec-cite ICAO Doc 9303 part 11 9.8.3.2 — the cryptographic checksum for AES
 * secure messaging is AES-CMAC as specified in NIST SP 800-38B, truncated to
 * eight octets BY THE CALLER.
 * spec-cite BSI TR-03110 part 3 A.2.4 — the PACE authentication token is the
 * same primitive over a different message, which is why this returns the full
 * sixteen octets and neither caller inherits the other's truncation.
 *
 * THE SUBKEY GENERATION OF RFC 4493 SECTION 2.3 AND THE TWO-CASE FINAL BLOCK OF
 * SECTION 2.4 ARE DELIBERATELY NOT RESTATED HERE. They are BouncyCastle's `CMac`,
 * exercised directly by the RFC 4493 §4 and SP 800-38B Appendix D vectors in the
 * corpus — all three key lengths, and every message length from zero to
 * sixty-four octets, which covers both the complete-final-block and the
 * padded-final-block branch many times over. Restating a published algorithm
 * that a linked library already implements correctly would be a third thing to
 * keep right, not a second check.
 *
 * The key length IS checked here rather than left to the engine. spec-cite FIPS
 * PUB 197 5 — AES is keyed at 128, 192 or 256 bits, and a checksum computed
 * under a key of some other length is the shape of defect 1.
 */
internal fun aesMAC(key: ByteArray, msg: ByteArray): ByteArray {
    if (key.size !in CMAC_KEY_LENGTHS) {
        Log.secureMessaging.error("AES-CMAC called with a ${key.size}-octet key")
        return ByteArray(0)
    }
    return try {
        val cmac = CMac(AESEngine.newInstance())
        cmac.init(KeyParameter(key.copyOf()))
        cmac.update(msg, 0, msg.size)
        val out = ByteArray(cmac.macSize)
        cmac.doFinal(out, 0)
        out
    } catch (failure: RuntimeException) {
        Log.secureMessaging.error("AES-CMAC failed: ${failure.javaClass.simpleName}")
        ByteArray(0)
    }
}

/** ISO/IEC 9797-1 7.3 — algorithm 3 takes K ‖ K', two eight-octet DES keys. */
private const val RETAIL_MAC_KEY_LENGTH = 16

/** spec-cite FIPS PUB 197 5 — AES is keyed at 128, 192 or 256 bits. */
private val CMAC_KEY_LENGTHS = setOf(16, 24, 32)
