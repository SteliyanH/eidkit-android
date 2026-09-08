/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

import org.bouncycastle.crypto.BlockCipher
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.DESEngine
import org.bouncycastle.crypto.engines.DESedeEngine
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV

/**
 * The block ciphers and modes ICAO 9303 secure messaging and BSI TR-03110 PACE
 * are defined over: AES in CBC and ECB, Triple-DES in CBC, and single DES as the
 * round function the retail MAC is built from.
 *
 * WRITTEN FROM THE STANDARDS, WITH THE TWIN'S NINE DEFECTS AS THE SPECIFICATION
 * OF WHAT TO GET RIGHT. Four of those nine were in this file's counterpart, and
 * each is answered at the code that answers it:
 *
 *  * a Triple-DES call that told the cipher the key was 24 octets whatever the
 *    buffer held — a 16-octet out-of-bounds READ OVER KEY MATERIAL that returned
 *    plausible ciphertext. See [tripleDESKeyBundle] and the key-length check in
 *    [runBlockCipher].
 *  * a `desDecrypt` that accepted an initialisation vector and passed NULL, so
 *    every CBC decryption silently ran under a zero IV. See [desDecrypt].
 *  * an `aesDecrypt` that extended a 16-octet AES key to 24 by the two-key
 *    Triple-DES rule. It is not reproduced, and the reason is at [aesDecrypt].
 *  * two cipher-name tables that disagreed, so a supported key length failed
 *    under one spelling. **There is no cipher-name table here at all** — see
 *    below.
 *
 * ## THE LIGHTWEIGHT API, NOT `javax.crypto.Cipher`, AND THAT IS DEFECT 8's ANSWER
 *
 * Every engine below is constructed by TYPE — `AESEngine`, `DESedeEngine`,
 * `DESEngine`, `CBCBlockCipher` — and never selected by a transformation string
 * such as `"DESede/CBC/NoPadding"`. Defect 8 of the twin's rewrite was two
 * cipher-NAME tables that drifted apart, so a key length that one accepted the
 * other rejected. A string that selects an algorithm is a table waiting to
 * disagree with another table; a constructor is not. It also removes the
 * question of WHICH installed JCE provider answered, which matters on Android,
 * where the platform ships a stripped BouncyCastle of its own under the same
 * name. **BouncyCastle, and only BouncyCastle** (war-council.yaml), means the
 * one this module depends on, reached without a provider lookup.
 *
 * ## NO PADDING IS EVER APPLIED HERE
 *
 * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the command data is padded by the
 * secure messaging layer, with ISO/IEC 7816-4 padding method 2, before it
 * reaches the cipher. Nothing here adds a second, wrong padding, which is why
 * the whole-blocks precondition has to be enforced by hand.
 *
 * ## FAILURE IS AN EMPTY ARRAY, AND THAT IS A CONTRACT
 *
 * These functions sit under a throwing boundary in `SecureMessaging` and
 * `PACEHandler`, which is where a typed error belongs. A caller that ignores the
 * result gets a value that cannot be mistaken for ciphertext. Every call site in
 * this library checks.
 *
 * ## BYTEARRAY IS MUTABLE
 *
 * Keys and initialisation vectors are copied on the way in, before anything is
 * validated or used, so a caller that reuses its buffer cannot change the key
 * a cipher is running under (docs/API-NAMES.md §1.1). BouncyCastle's
 * `KeyParameter` copies as well; this does not rely on that.
 */

/** spec-cite FIPS PUB 197 5 — AES is keyed at 128, 192 or 256 bits. */
private val AES_KEY_LENGTHS = intArrayOf(16, 24, 32)

/** spec-cite NIST SP 800-38A 6.1 — the AES block is sixteen octets. */
internal const val AES_BLOCK_SIZE: Int = 16

/** spec-cite FIPS PUB 46-3 — the DES block is eight octets and its key is eight. */
internal const val DES_BLOCK_SIZE: Int = 8

/** spec-cite NIST SP 800-67 2 — a Triple-DES key bundle is three DES keys. */
private const val TRIPLE_DES_KEY_LENGTH = 24

/** The two-key form ICAO derives, before K3 = K1 is restored. */
private const val TWO_KEY_TRIPLE_DES_LENGTH = 16

/**
 * Everything one block cipher operation needs, gathered so that it can be
 * checked in ONE place instead of six.
 *
 * The twin's predecessor had six near-identical copies of one call, each with
 * its own subtly different treatment of the key, the initialisation vector and
 * the failure path. Two of those differences were defects and one was a
 * memory-safety hazard.
 */
private class BlockCipherRequest(
    val name: String,
    val forEncryption: Boolean,
    val engine: () -> BlockCipher,
    /** `true` selects ECB; `false` selects CBC. */
    val ecb: Boolean,
    val key: ByteArray,
    /** The key lengths the algorithm admits, in octets. */
    val keyLengths: IntArray,
    /** Required to be absent in ECB, and exactly one block in CBC. */
    val iv: ByteArray?,
    val input: ByteArray,
    val blockSize: Int,
)

/**
 * Runs one block cipher operation, having first checked everything the standards
 * require of its arguments.
 */
private fun runBlockCipher(request: BlockCipherRequest): ByteArray {
    // spec-cite NIST SP 800-38A 6.1 and 6.2 — in ECB and CBC the plaintext is a
    // sequence of COMPLETE blocks. With no padding mode set, an input that is
    // not a whole number of blocks has no defined answer.
    if (request.input.isEmpty() || request.input.size % request.blockSize != 0) {
        Log.secureMessaging.error(
            "${request.name}: ${request.input.size} octets is not a whole number of blocks",
        )
        return ByteArray(0)
    }
    // DEFECT 1, AND IT IS THE REASON THIS CHECK IS BEFORE ANYTHING ELSE TOUCHES
    // THE KEY. The twin's predecessor passed a hardcoded key length whatever the
    // buffer held, so an eight-octet key was read as twenty-four: an
    // out-of-bounds read over key material that returned plausible ciphertext
    // rather than failing. Seven of eight invalid Triple-DES key lengths were
    // accepted. A key the algorithm does not admit never reaches an engine.
    if (request.key.size !in request.keyLengths.toList()) {
        Log.secureMessaging.error("${request.name}: ${request.key.size} is not a valid key length")
        return ByteArray(0)
    }
    if (request.ecb) {
        // spec-cite NIST SP 800-38A 6.1 — ECB takes no initialisation vector.
        // Accepting one and ignoring it is how a caller comes to believe a
        // chained mode is in use when it is not.
        if (request.iv != null) {
            Log.secureMessaging.error("${request.name}: ECB takes no initialisation vector")
            return ByteArray(0)
        }
    } else {
        // spec-cite NIST SP 800-38A 6.2 — CBC's initialisation vector is one
        // block. A short or absent one is not a zero IV; it is a mistake.
        if (request.iv == null || request.iv.size != request.blockSize) {
            Log.secureMessaging.error("${request.name}: CBC needs a full-block initialisation vector")
            return ByteArray(0)
        }
    }

    return try {
        val cipher: BlockCipher = if (request.ecb) {
            request.engine()
        } else {
            CBCBlockCipher.newInstance(request.engine())
        }
        val parameters = if (request.ecb) {
            KeyParameter(request.key)
        } else {
            ParametersWithIV(KeyParameter(request.key), request.iv)
        }
        cipher.init(request.forEncryption, parameters)
        val output = ByteArray(request.input.size)
        var offset = 0
        while (offset < request.input.size) {
            cipher.processBlock(request.input, offset, output, offset)
            offset += request.blockSize
        }
        output
    } catch (failure: RuntimeException) {
        // BouncyCastle reports a refused key or parameter as an unchecked
        // exception. It becomes the same empty result every other refusal
        // produces, so no caller has to know which layer said no.
        Log.secureMessaging.error("${request.name} failed: ${failure.javaClass.simpleName}")
        ByteArray(0)
    }
}

// MARK: - AES

/**
 * AES in CBC mode, no padding.
 *
 * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — AES secure messaging enciphers the
 * padded command data in CBC mode, with the initialisation vector derived from
 * the send sequence counter.
 * spec-cite NIST SP 800-38A 6.2 — the CBC encryption equations.
 */
internal fun aesEncrypt(key: ByteArray, message: ByteArray, iv: ByteArray): ByteArray = runBlockCipher(
    BlockCipherRequest(
        name = "aesEncrypt",
        forEncryption = true,
        engine = { AESEngine.newInstance() },
        ecb = false,
        key = key.copyOf(),
        keyLengths = AES_KEY_LENGTHS,
        iv = iv.copyOf(),
        input = message,
        blockSize = AES_BLOCK_SIZE,
    ),
)

/**
 * AES in CBC mode, no padding — the inverse cipher.
 *
 * spec-cite NIST SP 800-38A 6.2 — the CBC decryption equations.
 *
 * THE TWIN'S PREDECESSOR EXTENDED A 16-OCTET AES KEY TO 24 by repeating its
 * first half — the two-key Triple-DES rule, applied to AES, where it means
 * nothing — and then passed the length of the ORIGINAL key, so the appended
 * octets were never read and no plaintext ever differed. It is not reproduced
 * here rather than reproduced-and-noted, because a reader cannot tell a harmless
 * mistake from a load-bearing one, and the next person to touch that length
 * would have made it load-bearing.
 */
internal fun aesDecrypt(key: ByteArray, message: ByteArray, iv: ByteArray): ByteArray = runBlockCipher(
    BlockCipherRequest(
        name = "aesDecrypt",
        forEncryption = false,
        engine = { AESEngine.newInstance() },
        ecb = false,
        key = key.copyOf(),
        keyLengths = AES_KEY_LENGTHS,
        iv = iv.copyOf(),
        input = message,
        blockSize = AES_BLOCK_SIZE,
    ),
)

/**
 * AES in ECB mode, no padding.
 *
 * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the initialisation vector for AES
 * secure messaging is the send sequence counter enciphered in ECB mode under the
 * session encryption key. That single-block encipherment is the ONLY reason ECB
 * appears anywhere in this library.
 * spec-cite NIST SP 800-38A 6.1 — the ECB encryption equations.
 */
internal fun aesECBEncrypt(key: ByteArray, message: ByteArray): ByteArray = runBlockCipher(
    BlockCipherRequest(
        name = "aesECBEncrypt",
        forEncryption = true,
        engine = { AESEngine.newInstance() },
        ecb = true,
        key = key.copyOf(),
        keyLengths = AES_KEY_LENGTHS,
        iv = null,
        input = message,
        blockSize = AES_BLOCK_SIZE,
    ),
)

// MARK: - Triple-DES

/**
 * Brings a Triple-DES key to the three-block form the cipher takes.
 *
 * spec-cite NIST SP 800-67 2 — the Triple Data Encryption Algorithm is keyed
 * with a bundle (K1, K2, K3), and keying option 2 sets K3 = K1. ICAO 9303
 * derives sixteen octets, which is that keying option in its two-key form: the
 * third block is not new key material, it is a restatement of the first.
 * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — secure messaging enciphers with
 * two-key Triple-DES in CBC mode.
 *
 * DEFECT 1 IS ANSWERED HERE AND AT THE LENGTH CHECK IN [runBlockCipher]. A key
 * that is NEITHER form is refused. The twin's predecessor extended only the
 * 16-octet case and then told the cipher the key was 24 octets long whatever it
 * actually was, so an 8-octet key produced a 16-octet out-of-bounds read. Both
 * halves of that are now impossible: a wrong length returns null here, and even
 * a correct-looking bundle is measured again before an engine sees it.
 */
private fun tripleDESKeyBundle(key: ByteArray): ByteArray? = when (key.size) {
    TRIPLE_DES_KEY_LENGTH -> key.copyOf()
    TWO_KEY_TRIPLE_DES_LENGTH -> key + key.copyOfRange(0, DES_BLOCK_SIZE)
    else -> {
        Log.secureMessaging.error("${key.size} is not a Triple-DES key length")
        null
    }
}

/**
 * Two-key Triple-DES in CBC mode, no padding.
 *
 * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the padded command data is enciphered
 * with Triple-DES in CBC mode under KSenc, with a zero initialisation vector.
 */
internal fun tripleDESEncrypt(key: ByteArray, message: ByteArray, iv: ByteArray): ByteArray {
    val bundle = tripleDESKeyBundle(key) ?: return ByteArray(0)
    return runBlockCipher(
        BlockCipherRequest(
            name = "tripleDESEncrypt",
            forEncryption = true,
            engine = { DESedeEngine() },
            ecb = false,
            key = bundle,
            keyLengths = intArrayOf(TRIPLE_DES_KEY_LENGTH),
            iv = iv.copyOf(),
            input = message,
            blockSize = DES_BLOCK_SIZE,
        ),
    )
}

/**
 * Two-key Triple-DES in CBC mode, no padding — the inverse cipher.
 *
 * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the response data is deciphered with
 * the same key and the same zero initialisation vector.
 */
internal fun tripleDESDecrypt(key: ByteArray, message: ByteArray, iv: ByteArray): ByteArray {
    val bundle = tripleDESKeyBundle(key) ?: return ByteArray(0)
    return runBlockCipher(
        BlockCipherRequest(
            name = "tripleDESDecrypt",
            forEncryption = false,
            engine = { DESedeEngine() },
            ecb = false,
            key = bundle,
            keyLengths = intArrayOf(TRIPLE_DES_KEY_LENGTH),
            iv = iv.copyOf(),
            input = message,
            blockSize = DES_BLOCK_SIZE,
        ),
    )
}

// MARK: - Single DES

/**
 * Single DES, in ECB or CBC.
 *
 * spec-cite FIPS PUB 46-3 — the DES encipherment function. This exists for ONE
 * caller: ISO/IEC 9797-1 MAC algorithm 3 chains under a single DES key and
 * applies the second key only in its output transformation, so the retail MAC
 * cannot be expressed with the Triple-DES functions above.
 *
 * @param ecb `true` selects ECB, in which [iv] must be absent.
 */
internal fun desEncrypt(key: ByteArray, message: ByteArray, iv: ByteArray?, ecb: Boolean): ByteArray = runBlockCipher(
    BlockCipherRequest(
        name = "desEncrypt",
        forEncryption = true,
        engine = { DESEngine() },
        ecb = ecb,
        key = key.copyOf(),
        keyLengths = intArrayOf(DES_BLOCK_SIZE),
        iv = iv?.copyOf(),
        input = message,
        blockSize = DES_BLOCK_SIZE,
    ),
)

/**
 * Single DES, in ECB or CBC — the inverse cipher.
 *
 * spec-cite FIPS PUB 46-3 — the DES decipherment function.
 *
 * DEFECT 7. THE TWIN'S PREDECESSOR TOOK AN INITIALISATION VECTOR AND THREW IT
 * AWAY: it bound the argument in a closure whose parameter was discarded and
 * passed a null pointer, so a CBC call silently ran under a zero IV. Its only
 * caller used ECB, where an IV is not used at all, so nothing observable ever
 * depended on it — but **a parameter accepted and ignored is a trap set for the
 * next caller, and that one was set inside a decryption.**
 *
 * The Kotlin shape makes the same trap easy to set again, in a way the Swift one
 * did not: an `iv: ByteArray = ByteArray(8)` default would compile, read
 * innocently, and silently supply a zero IV to every caller who forgot. The
 * parameter is therefore NULLABLE AND HAS NO DEFAULT, so ECB must pass `null`
 * and CBC must pass a vector, and [runBlockCipher] refuses each of the two
 * mistakes explicitly.
 *
 * ONE STEP STRICTER THAN THE TWIN, DELIBERATELY. iOS silences the argument in
 * ECB — `iv: ecb ? nil : iv` — so a caller that passes a vector and expects a
 * chained mode is given ECB and told nothing. That is the same trap one layer
 * out. Here the argument is passed straight through and an initialisation
 * vector supplied in ECB is REFUSED. Both callers in this library pass `null`,
 * so no reachable behaviour differs; what differs is what happens to the next
 * caller who is wrong.
 */
internal fun desDecrypt(key: ByteArray, message: ByteArray, iv: ByteArray?, ecb: Boolean): ByteArray = runBlockCipher(
    BlockCipherRequest(
        name = "desDecrypt",
        forEncryption = false,
        engine = { DESEngine() },
        ecb = ecb,
        key = key.copyOf(),
        keyLengths = intArrayOf(DES_BLOCK_SIZE),
        iv = iv?.copyOf(),
        input = message,
        blockSize = DES_BLOCK_SIZE,
    ),
)
