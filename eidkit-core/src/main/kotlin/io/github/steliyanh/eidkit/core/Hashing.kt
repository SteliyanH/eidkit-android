/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

import io.github.steliyanh.eidkit.protocols.HashAlgorithm
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest

/**
 * The digests TR-03110 key derivation and challenge hashing are defined over.
 *
 * THE ALGORITHM NAMES ARRIVE FROM THE CARD. They come off EF.CardAccess by way
 * of the protocol object identifier, in the Java-style mnemonics the standards
 * use in their tables, and this library does not get to choose their spelling.
 * Both the bare (`SHA256`) and the hyphenated (`SHA-256`) forms appear in the
 * documents interchangeably, so both are accepted — but they are resolved ONCE,
 * here, into a typed value, and every step after that is typed. That is the
 * shape defect 8 asks for: a name that selects an algorithm is a table waiting
 * to disagree with another table, so there is exactly one.
 *
 * [HashAlgorithm] itself lives in `io.github.steliyanh.eidkit.protocols` because it is a
 * mirrored contract name (docs/API-NAMES.md §5). The resolution and the
 * computation live here, with the other primitives.
 */

/**
 * The digest named by a specification spelling, or null when it is not one this
 * library computes.
 *
 * Mirrors the twin's `HashAlgorithm(specName:)`. It is a function rather than a
 * constructor because Kotlin enums cannot carry a failable initialiser, and it
 * is `internal` because the enum is the contract name and this is the parser.
 */
internal fun hashAlgorithm(specName: String): HashAlgorithm? {
    val normalised = specName.lowercase().replace("-", "")
    return HashAlgorithm.entries.firstOrNull { it.name == normalised }
}

/** A fresh digest for [this]. BouncyCastle digests are stateful; never shared. */
private fun HashAlgorithm.digest(): Digest = when (this) {
    HashAlgorithm.sha1 -> SHA1Digest()
    HashAlgorithm.sha256 -> SHA256Digest()
    HashAlgorithm.sha384 -> SHA384Digest()
    HashAlgorithm.sha512 -> SHA512Digest()
}

/**
 * Hashes a sequence of data elements, in order, with one digest.
 *
 * The elements are fed to one digest rather than hashed separately and joined:
 * the derivations that use this hash a CONCATENATION, and a per-element digest
 * would be a different function with the same shape.
 */
internal fun calcHash(dataElements: List<ByteArray>, algorithm: HashAlgorithm): ByteArray {
    val digest = algorithm.digest()
    for (element in dataElements) {
        digest.update(element, 0, element.size)
    }
    val out = ByteArray(digest.digestSize)
    digest.doFinal(out, 0)
    return out
}

/**
 * Hashes one buffer with the digest named by [hashAlgorithmName].
 *
 * SHA-224 IS ACCEPTED THOUGH IT IS NOT A [HashAlgorithm] CASE, exactly as on the
 * twin. The enum is a mirrored contract name and holds the four digests the PACE
 * object identifiers can select; SHA-224 reaches this library only as a free
 * digest name and adding a case for it would change the contract on both
 * platforms for something no ceremony selects.
 *
 * @throws CardError.UnsupportedDigestAlgorithm for a name this library does not
 *   compute. Never a default, and never a silently different digest.
 */
internal fun calcHash(data: ByteArray, hashAlgorithmName: String): ByteArray {
    val normalised = hashAlgorithmName.lowercase().replace("-", "")
    if (normalised == "sha224") {
        val digest = SHA224Digest()
        digest.update(data, 0, data.size)
        val out = ByteArray(digest.digestSize)
        digest.doFinal(out, 0)
        return out
    }
    val algorithm = hashAlgorithm(hashAlgorithmName)
        ?: throw CardError.UnsupportedDigestAlgorithm(hashAlgorithmName)
    return calcHash(listOf(data), algorithm)
}

/** SHA-1 over one buffer. Named for the clause that asks for it by name. */
internal fun calcSHA1Hash(data: ByteArray): ByteArray = calcHash(listOf(data), HashAlgorithm.sha1)
