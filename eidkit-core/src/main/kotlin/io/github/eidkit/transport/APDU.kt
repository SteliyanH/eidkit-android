/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.transport

import io.github.eidkit.core.StatusWord
import io.github.eidkit.core.TransportError

/**
 * A command APDU, as logical fields.
 *
 * DIVERGENCE 1, AND THE REASON IS BYTE PARITY RATHER THAN TASTE
 * (docs/API-NAMES.md §1). `EIDREADER_LIBRARY_ARCHITECTURE.md` sketches
 * `transceive(ByteArray) -> ByteArray`, and the predecessor `IEIDDevice` has
 * exactly that shape. EIDKit's transport signature is
 * `transceive(CommandAPDU) -> ResponseAPDU` on both platforms instead, because
 * on iOS the bytes that reach the card are produced by CoreNFC from
 * `NFCISO7816APDU`; routing everything through a byte-array signature would have
 * put EIDKit's own encoder in that path and made the extraction capable of
 * changing what a card sees.
 *
 * So this type carries the LOGICAL fields, and additionally carries
 * [rawEncoding] for the finished byte strings secure messaging emits. The raw
 * device interface underneath — `IsoDep.transceive(ByteArray)` — keeps the
 * byte-array shape, which is also what YubiKit does.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1): safe to publish. Every property is a
 * `val`; [data] and [rawEncoding] are defensively copied on the way in and on
 * the way out, because `ByteArray` is mutable and Kotlin will not stop a caller
 * from writing into one it handed over.
 *
 * @throws TransportError from [serialize] and from the raw-encoding constructor.
 */
public class CommandAPDU(
    public val cla: Byte,
    public val ins: Byte,
    public val p1: Byte,
    public val p2: Byte,
    data: ByteArray? = null,
    public val le: Int? = null,
    rawEncoding: ByteArray? = null,
) {
    private val dataStorage: ByteArray? = data?.copyOf()
    private val rawStorage: ByteArray? = rawEncoding?.copyOf()

    public val data: ByteArray? get() = dataStorage?.copyOf()

    /**
     * The exact bytes to put on the wire, when something upstream has already
     * produced them. Secure messaging emits a finished command; re-encoding it
     * from fields would be a second implementation of the encoder in the one
     * place where the bytes must not change.
     */
    public val rawEncoding: ByteArray? get() = rawStorage?.copyOf()

    /** @throws TransportError.MalformedCommand if the bytes are not an APDU. */
    public fun serialize(): ByteArray = TODO("Wave 2 — the APDU codec is ported behind a byte-parity harness")

    public companion object {
        /** @throws TransportError.MalformedCommand if the bytes are not an APDU. */
        public fun fromRawEncoding(rawEncoding: ByteArray): CommandAPDU =
            TODO("Wave 2 — the APDU codec is ported behind a byte-parity harness")
    }
}

/**
 * A response APDU: the body the card returned, and its status word.
 *
 * A TRANSPORT NEVER DECIDES THAT A STATUS WORD IS AN ERROR. It reports it
 * faithfully and the card session maps it, because the meaning of a status word
 * depends on the loaded profile.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1): safe to publish, with [data] copied in
 * and out for the reason given on [CommandAPDU].
 */
public class ResponseAPDU(data: ByteArray, public val statusWord: StatusWord) {
    private val dataStorage: ByteArray = data.copyOf()

    public constructor(data: ByteArray, sw1: Byte, sw2: Byte) : this(data, StatusWord(sw1, sw2))

    public val data: ByteArray get() = dataStorage.copyOf()

    public val sw1: Byte get() = statusWord.sw1

    public val sw2: Byte get() = statusWord.sw2

    public val rawEncoding: ByteArray get() = dataStorage + byteArrayOf(statusWord.sw1, statusWord.sw2)

    public companion object {
        /** @throws TransportError.TruncatedResponse if fewer than two bytes arrived. */
        public fun fromRawEncoding(rawEncoding: ByteArray): ResponseAPDU =
            TODO("Wave 2 — the APDU codec is ported behind a byte-parity harness")
    }
}
