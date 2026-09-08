/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

/**
 * The whole of `IsoDep`, as a value a JVM test can hold.
 *
 * THIS IS WHAT THE SEAM BOUGHT. `NFCCardTransport` was the one type in this
 * repository no test could reach, for the same reason the iOS reader session was
 * — and that session produced a blocking defect in four consecutive reviews
 * before it was deleted. Everything the transport DECIDES now runs against this
 * class: capability derivation, the timeout write, the length guard, the
 * connectedness check, the encode, the decode and every error mapping. What is
 * left below the seam is `IsoDepNFCLink`, which forwards and nothing else.
 *
 * The link can be told to misbehave in each of the ways a real one can: report
 * no length, report a length that disagrees with its extended-length flag, be
 * disconnected, answer too few bytes, answer a buffer it then overwrites, raise
 * a typed failure, raise an untyped one, or raise cancellation.
 */
class FakeNFCLink(
    override var maxTransceiveLength: Int = SHORT_FORM_MAXIMUM_APDU,
    override var isExtendedLengthApduSupported: Boolean = false,
    override var isConnected: Boolean = true,
    private val answer: (ByteArray) -> ByteArray = { echoOf(it) },
) : NFCLink {

    /** Every command handed to the link, in order, as the exact arrays it received. */
    val received: MutableList<ByteArray> = mutableListOf()

    /** How many times the timeout was written. A host-visible side effect, so it is counted. */
    var timeoutWrites: Int = 0
        private set

    override var timeoutMillis: Int = UNSET_TIMEOUT
        set(value) {
            field = value
            timeoutWrites++
        }

    override fun transceive(command: ByteArray): ByteArray {
        received += command
        return answer(command)
    }

    companion object {
        /**
         * Four header bytes, one Lc, its two hundred and fifty-five body bytes and
         * one Le.
         *
         * spec-cite ISO 7816-4 §5.1 — the short-form ceiling, generic to every ISO
         * 7816 card. It is an exchange size and not card knowledge.
         */
        const val SHORT_FORM_MAXIMUM_APDU = 261

        /** A value no test sets, so "was it written" can be answered without a null. */
        const val UNSET_TIMEOUT = -1

        /**
         * An answer built from the command's own length, so no test in this file
         * carries a byte constant: the body counts up from zero and the last two
         * bytes are the status word.
         */
        fun echoOf(command: ByteArray): ByteArray = ByteArray(command.size + 2) { it.toByte() }
    }
}
