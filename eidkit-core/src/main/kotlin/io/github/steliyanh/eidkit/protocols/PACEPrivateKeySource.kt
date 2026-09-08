/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.protocols

import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.error

/**
 * THE SEAM THAT MAKES THE PACE CEREMONY REPLAYABLE.
 *
 * spec-cite BSI TR-03110 part 3 3.2.2 and 3.2.3 — the terminal generates two
 * ephemeral key pairs during PACE: one for the nonce mapping and one over the
 * mapped domain parameters. Both private keys MUST be drawn afresh, at random,
 * for every run. That is not a detail; a PACE run with a reused or predictable
 * ephemeral key gives away the session.
 *
 * ## WHY THIS TYPE EXISTS
 *
 * Because those two keys are random, the published worked example in
 * TR-03110-3 / ICAO 9303-11 cannot be driven through [PACEHandler.doPACE] at
 * all. Every arithmetic and encoding step can be pinned against the document
 * separately — the nonce, the mapping, the agreement, both tokens, the session
 * keys — but the ORDER the data objects are exchanged in, and the wiring between
 * the steps, would be pinned by nothing. This closes that gap: a test can supply
 * the document's private keys and drive the REAL ceremony against a scripted
 * chip.
 *
 * ## WHY IT IS SAFE, as three things each answering a different objection
 *
 *  1. **IT IS INTERNAL.** [PACEHandler.privateKeySource] is not public. No
 *     consumer of this library can reach it; only this module and its tests can.
 *     A seam an application could set would be a way to destroy PACE from
 *     outside the library, and this is not one.
 *  2. **THE DEFAULT IS THE CSPRNG, AND THE DEFAULT IS WHAT PRODUCTION USES.**
 *     [random] returns null for every role, which means "draw one" — the code
 *     path is exactly the one that would run if this type did not exist.
 *     `SpecPACECeremonyReplayTest.theDefaultPrivateKeySourceDrawsFromTheCSPRNG`
 *     asserts that, so the seam cannot silently become a behaviour change.
 *  3. **USING IT IS LOUD.** Every supplied scalar is logged at error level, by
 *     ROLE, with no key material in the message. A build that somehow shipped
 *     with a fixed key says so in the log on every PACE run.
 *
 * It supplies ONLY the two values the standard requires to be random. **The
 * password key is deliberately NOT here and must not be**: it is derived from
 * the password by a published function and is already pinned by the corpus, so
 * there is nothing about it a seam would reveal and everything about it a seam
 * would endanger.
 *
 * THE TRADEOFF, IN THREE LINES. The alternative is to leave `doPACE`
 * unreplayable and pin the ceremony's wiring by review alone. A seam is a small
 * permanent hazard bought in exchange for a permanent check; the three
 * properties above are the price of making that trade honestly.
 *
 * **`ByteArray` is mutable**, so a supplied scalar is copied on the way out. A
 * test that reused its buffer could otherwise change the key mid-ceremony.
 */
internal class PACEPrivateKeySource(private val scalar: (Role) -> ByteArray?) {

    /** Which of the two random key pairs is being asked for. */
    enum class Role {
        /**
         * spec-cite BSI TR-03110 part 3 3.2.2 — the terminal's ephemeral key
         * pair for the anonymous Diffie-Hellman that produces the mapping
         * secret H.
         */
        mapping,

        /**
         * spec-cite BSI TR-03110 part 3 3.2.3 — the terminal's ephemeral key
         * pair over the MAPPED domain parameters, whose public key is sent in
         * the third GENERAL AUTHENTICATE and whose private key produces the
         * shared secret the session keys come from.
         */
        keyAgreement,
    }

    /**
     * The scalar for [role], as unsigned big-endian octets, or null to draw one
     * from the cryptographically secure random number generator.
     *
     * The log message names the role and NEVER the value. A fixed PACE ephemeral
     * key is a total loss of the session's confidentiality, so a build that has
     * one must be able to say so without printing it.
     */
    fun fixedScalar(role: Role): ByteArray? {
        val value = scalar(role) ?: return null
        Log.pace.error(
            "PACE is using an INJECTED ${role.name} private key rather than a random one. " +
                "This is a test path and must never be reached in production.",
        )
        return value.copyOf()
    }

    companion object {
        /**
         * The production source: nothing is fixed, everything is drawn at
         * random.
         *
         * This is the default value of [PACEHandler.privateKeySource] and the
         * only value anything outside this module can cause to be used.
         */
        val random: PACEPrivateKeySource = PACEPrivateKeySource { null }
    }
}
