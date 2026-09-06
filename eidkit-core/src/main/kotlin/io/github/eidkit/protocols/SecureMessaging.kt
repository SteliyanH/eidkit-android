/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.protocols

import io.github.eidkit.core.CardError
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU
import javax.crypto.SecretKey

/**
 * Derives the session keys PACE and secure messaging use.
 *
 * DERIVED FROM AndyQ/NFCPassportReader BY WAY OF JMRTD — see NOTICE. The
 * predecessor's `CardSecureMessagingSessionKeyGenerator` is a Kotlin translation
 * of AndyQ's Swift `SecureMessagingSessionKeyGenerator`, which is itself a port
 * of JMRTD's `Util.deriveKey`. The three-entry mode enum, the
 * `inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation` name and the
 * `getHash(algo:dataElements:)` shape are all upstream, and the upstream notice
 * was stripped. This repository restores it.
 *
 * @throws CardError
 */
public class SecureMessagingSessionKeyGenerator {

    /**
     * Wire-level constants of the key derivation function.
     *
     * `lowerCamelCase` entries, not `SCREAMING_SNAKE_CASE`, per
     * docs/API-NAMES.md rule 3.
     */
    public enum class Mode { encryption, mac, pace }

    /** @throws CardError.UnsupportedKeyLength, .UnsupportedCipherAlgorithm */
    public fun deriveKey(
        keySeed: ByteArray,
        cipherAlgorithm: String,
        keyLength: Int,
        nonce: ByteArray?,
        mode: Mode,
        paceKeyReference: Byte?,
    ): SecretKey = TODO("Wave 3 — key derivation lands behind known-answer vectors")

    /** @throws CardError.UnsupportedDigestAlgorithm */
    public fun getHash(algo: String, dataElements: List<ByteArray>): ByteArray =
        TODO("Wave 3 — key derivation lands behind known-answer vectors")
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
