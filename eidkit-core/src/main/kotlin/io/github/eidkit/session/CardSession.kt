/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.session

import io.github.eidkit.core.StatusWord
import io.github.eidkit.profile.CardProfile
import io.github.eidkit.profile.ProfileCredential
import io.github.eidkit.profile.ProfileError
import io.github.eidkit.profile.ProfileFile
import io.github.eidkit.profile.StatusWordMapping
import io.github.eidkit.profile.StatusWordPattern
import io.github.eidkit.protocols.SecureMessaging
import io.github.eidkit.transport.CardTransportChain
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU
import io.github.eidkit.transport.wrappers.TranscriptEntry

/**
 * How a chunked READ BINARY degrades when the link cannot sustain the first
 * chunk size.
 *
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 2: iOS had a fallback and Android
 * had none, so Android failed on a device with a small `maxTransceiveLength`
 * where iOS degraded gracefully. Both platforms get the fallback, and it lives
 * here rather than in card logic.
 *
 * THE VALUES ARE NOT CARD KNOWLEDGE. They are properties of a contactless link's
 * throughput, not of any card's file layout, and a host may replace them.
 *
 * THREAD SAFETY: safe to publish. All `val`, all primitives.
 */
public data class ChunkedReadPolicy(
    public val chunkSize: Int = defaultChunkSize,
    public val degradedChunkSize: Int = defaultDegradedChunkSize,
) {
    /** The next policy to try, or null when there is nothing left to degrade to. */
    public fun degrade(): ChunkedReadPolicy? =
        if (chunkSize <= degradedChunkSize) null else copy(chunkSize = degradedChunkSize)

    public companion object {
        // spec-cite ISO 7816-4 §5.1 short-Le ceiling, minus the secure messaging
        // overhead a protected READ BINARY adds. Link throughput, not card data.
        public const val defaultChunkSize: Int = 0xE7
        public const val defaultDegradedChunkSize: Int = 0xA0
    }
}

/**
 * Layer 2. Turns profile-named things into ISO 7816-4 commands, and turns status
 * words into typed errors using the loaded profile's table.
 *
 * IT CONTAINS NO CARD CONSTANTS OF ITS OWN, and it never will. Every file
 * identifier, key reference and status-word meaning comes from the
 * [CardProfile] the host supplied.
 *
 * ## THREAD SAFETY: DELIBERATELY NOT PUBLISHABLE (docs/API-NAMES.md §1.1)
 *
 * A `CardSession` is constructed inside a `withTransport` body, used by one
 * interpreter on one coroutine, and discarded when the body returns. It never
 * crosses a boundary, so it owes no guarantee — and claiming one would invite a
 * host to store a session and reuse it across operations. Its state says why
 * that is wrong: it describes ONE authenticated session with ONE card.
 *
 * @throws io.github.eidkit.core.CardError for card-side failures.
 * @throws io.github.eidkit.core.TransportError, UNCHANGED, from the link below.
 *   That a `TransportError` reaches the caller unwrapped is a property this
 *   layer must hold; see `CardTransport.transceive`.
 */
public class CardSession(public val profile: CardProfile, private val chain: CardTransportChain) {
    private var readPolicy: ChunkedReadPolicy = ChunkedReadPolicy()

    /** Empty unless the chain was built with recording on. */
    public val transcript: List<TranscriptEntry> get() = chain.recorder?.transcript.orEmpty()

    public val isSecureChannelEstablished: Boolean get() = chain.secureMessaging.isEstablished

    public fun overrideReadChunkSize(size: Int) {
        readPolicy = readPolicy.copy(chunkSize = size)
    }

    /** Steps the read policy down one rung. Returns false when there is no rung left. */
    public fun reduceReadChunkSize(): Boolean {
        val next = readPolicy.degrade() ?: return false
        readPolicy = next
        return true
    }

    public fun installSecureMessaging(secureMessaging: SecureMessaging) {
        chain.secureMessaging.install(secureMessaging)
    }

    // ── Credentials established in THIS session ──────────────────────────

    private val established = mutableListOf<String>()

    /**
     * The credentials PACE has established during this session, in the order
     * they were established.
     *
     * IT IS SESSION STATE, AND THAT IS WHY A `CardSession` IS NOT REUSABLE. It
     * describes ONE authenticated session with ONE card; carrying it across
     * cards would let an operation run on a card that never presented the
     * credential the operation requires. A snapshot is handed out for the reason
     * everything else here hands out snapshots.
     */
    public val establishedCredentials: List<String> get() = established.toList()

    /** Records that a credential has been established. Called by the PACE native operation. */
    internal fun markCredentialEstablished(name: String) {
        established.add(name)
    }

    /**
     * Refuses an operation whose preconditions are not met, BEFORE any of its
     * steps runs.
     *
     * Requirements are written `pace:<credential>` in the profile. The failure
     * names the operation and the requirement, because "which credential" and
     * "which operation wanted it" are two different things a host has to tell
     * apart to prompt for the right thing.
     *
     * @throws io.github.eidkit.profile.ProfileError.RequiredCapabilityMissing
     */
    internal fun requireCredentials(requirements: List<String>, operation: String) {
        for (requirement in requirements) {
            val credential = requirement.removePrefix(REQUIREMENT_PREFIX)
            if (credential !in established) {
                throw ProfileError.RequiredCapabilityMissing(
                    "operation '$operation' requires $requirement, which has not been established",
                )
            }
        }
    }

    // ── Commands, one per ISO instruction ────────────────────────────────
    // The step interpreter calls exactly these, and the profile decides which,
    // with what arguments, in what order.

    public suspend fun transmit(
        command: CommandAPDU,
        accepting: List<StatusWordPattern> = emptyList(),
        overrides: List<Pair<StatusWordPattern, StatusWordMapping>> = emptyList(),
    ): ResponseAPDU = TODO("Wave 2 — the card session lands with the APDU codec")

    public suspend fun select(
        file: ProfileFile,
        accepting: List<StatusWordPattern> = emptyList(),
        overrides: List<Pair<StatusWordPattern, StatusWordMapping>> = emptyList(),
    ): ResponseAPDU = TODO("Wave 2 — SELECT lands with the APDU codec")

    /** READ BINARY, chunked according to the current [ChunkedReadPolicy]. */
    public suspend fun readBinary(): ByteArray = TODO("Wave 2 — chunked READ BINARY")

    /** READ BINARY in one extended-length command, where the link allows it. */
    public suspend fun readBinaryWholeFile(): ByteArray = TODO("Wave 2 — whole-file READ BINARY")

    public suspend fun manageSecurityEnvironment(p1: Byte, p2: Byte, keyReference: ByteArray): ResponseAPDU =
        TODO("Wave 2 — MSE")

    public suspend fun verify(credential: ProfileCredential, value: ByteArray): ResponseAPDU = TODO("Wave 2 — VERIFY")

    public suspend fun changeReferenceData(p1: Byte, p2: Byte, data: ByteArray): ResponseAPDU =
        TODO("Wave 2 — CHANGE REFERENCE DATA")

    public suspend fun performSecurityOperation(p1: Byte, p2: Byte, data: ByteArray, le: Int?): ResponseAPDU =
        TODO("Wave 2 — PSO")

    /** MSE:Set AT, the first step of PACE. */
    public suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?): ResponseAPDU =
        TODO("Wave 3 — MSE:Set AT lands with pace")

    public suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ResponseAPDU =
        TODO("Wave 3 — GENERAL AUTHENTICATE lands with pace")

    /** Maps a status word through the profile's table. Null means success. */
    internal fun error(statusWord: StatusWord) = profile.statusWords.error(statusWord)

    private companion object {
        /** Operation preconditions are written `pace:<credential>` in the profile. */
        const val REQUIREMENT_PREFIX = "pace:"
    }
}
