/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.AES_BLOCK_SIZE
import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.aesDecrypt
import io.github.steliyanh.eidkit.core.aesECBEncrypt
import io.github.steliyanh.eidkit.core.aesEncrypt
import io.github.steliyanh.eidkit.core.asn1Length
import io.github.steliyanh.eidkit.core.mac
import io.github.steliyanh.eidkit.core.pad
import io.github.steliyanh.eidkit.core.unpad
import io.github.steliyanh.eidkit.core.unwrapDO
import io.github.steliyanh.eidkit.core.wrapDO
import io.github.steliyanh.eidkit.protocols.CardAccess
import io.github.steliyanh.eidkit.protocols.EllipticCurveKeyPair
import io.github.steliyanh.eidkit.protocols.PACEChannel
import io.github.steliyanh.eidkit.protocols.PACEHandler
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportCapabilities
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.math.ec.ECPoint
import java.math.BigInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * A CARD, SIMULATED AT THE TRANSPORT — the thing that made an end-to-end
 * ceremony test impossible until now.
 *
 * `SpecPACECeremonyReplayTest`, and its twin on iOS, drives the real `doPACE`
 * against a `PACEChannel` double. That proves the ceremony's ARITHMETIC and its
 * ORDER, and it stops one layer above the wire: nothing in it encodes an APDU,
 * nothing selects a file, and nothing is ever protected. **This answers
 * `transceive`**, so everything between `EIDReader` and the octets is in the
 * path — the step interpreter, the card session's eleven commands, the APDU
 * codec, and the whole decorator chain with secure messaging inside it.
 *
 * ## IT IS A PEER, NOT A SCRIPT
 *
 * The chip runs the OTHER HALF of PACE for real: it draws its own ephemeral
 * keys, computes the mapping from the terminal's point, agrees a shared secret,
 * derives the session keys and both authentication tokens, and REFUSES a
 * terminal whose token does not verify. That is why the terminal here uses the
 * PRODUCTION random-scalar path rather than the replayable seam — the two sides
 * agree because the protocol worked, not because both read the same script.
 *
 * The arithmetic itself is anchored elsewhere, and deliberately: the 94-vector
 * corpus pins every step against the published worked example, and the replay
 * suite pins the ORDER against it. What this proves is the WIRING, which no
 * vector can reach.
 *
 * ## NOT A RECORDING, AND IT CANNOT BECOME ONE
 *
 * war-council.yaml forbids a transcript captured from a real card, because a
 * recording encodes exactly the identifiers the constants gate forbids. **No
 * file identifier, key reference or status word is written in this file.** The
 * files this card serves are keyed by identifiers read out of the profile
 * fixture at run time, so changing the fixture changes the card and neither can
 * drift away from the other.
 */
class SimulatedCard(
    /** File contents, keyed by the identifier the profile selects them with. */
    private val files: Map<String, ByteArray>,
    /** The PACE half of the chip. */
    private val chip: PACEChip,
    /** What a PERFORM SECURITY OPERATION answers, given the length asked for. */
    private val signature: (Int) -> ByteArray,
    override val capabilities: CardTransportCapabilities = CardTransportCapabilities(
        maxCommandLength = 65535,
        maxResponseLength = 65536,
        supportsExtendedLength = true,
        isRemovable = false,
    ),
) : CardTransport {

    /** One exchange as the CARD saw it, after unprotecting. */
    class Observed(val plain: CommandAPDU, val wasProtected: Boolean)

    private val lock = ReentrantLock()
    private val observed = mutableListOf<Observed>()

    /** A snapshot, oldest first. */
    val exchanges: List<Observed> get() = lock.withLock { observed.toList() }

    /** How many PACE ceremonies this card has completed. */
    var completedPACERuns: Int = 0
        private set

    /** The credential references MSE:Set AT announced, in the order it did. */
    val announcedCredentials: MutableList<Byte> = mutableListOf()

    private var selected: String = ""
    private var session: ChipSecureMessaging? = null
    private var pendingSession: ChipSecureMessaging? = null

    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        val live = session
        val plain = live?.unprotectCommand(command) ?: command
        lock.withLock { observed.add(Observed(plain, live != null)) }

        val answer = dispatch(plain)
        val protectedAnswer = live?.protectResponse(answer) ?: answer

        // THE ORDER IS THE PROTOCOL'S. The terminal unprotects the fourth
        // GENERAL AUTHENTICATE's answer with the OLD session and installs the new
        // one only afterwards, so this card must too — which is also what makes a
        // second PACE run travel inside the first one's channel.
        pendingSession?.let {
            session = it
            pendingSession = null
        }
        return protectedAnswer
    }

    private fun dispatch(command: CommandAPDU): ResponseAPDU = when (command.ins) {
        INSTRUCTION_SELECT -> {
            selected = hexOf(command.data ?: ByteArray(0))
            ResponseAPDU(ByteArray(0), StatusWord.success)
        }
        INSTRUCTION_READ_BINARY -> readBinary(command)
        INSTRUCTION_MSE -> manageSecurityEnvironment(command)
        INSTRUCTION_GENERAL_AUTHENTICATE -> generalAuthenticate(command)
        INSTRUCTION_PSO -> ResponseAPDU(signature(command.le ?: 0), StatusWord.success)
        INSTRUCTION_VERIFY, INSTRUCTION_CHANGE_REFERENCE_DATA ->
            ResponseAPDU(ByteArray(0), StatusWord.success)
        else -> throw AssertionError("the card was sent an instruction it does not implement")
    }

    /**
     * spec-cite ISO 7816-4 §11.2.3 — with bit 8 of P1 at zero, P1 and P2 are the
     * offset into the file, most significant octet first.
     */
    private fun readBinary(command: CommandAPDU): ResponseAPDU {
        val file = files[selected] ?: throw AssertionError("a read of an unselected or unknown file")
        val offset = ((command.p1.toInt() and BYTE_MASK) shl Byte.SIZE_BITS) or (command.p2.toInt() and BYTE_MASK)
        if (offset >= file.size) {
            return ResponseAPDU(ByteArray(0), StatusWord.success)
        }
        val wanted = command.le ?: 0
        val end = minOf(file.size, if (wanted <= 0) file.size else offset + wanted)
        return ResponseAPDU(file.copyOfRange(offset, end), StatusWord.success)
    }

    private fun manageSecurityEnvironment(command: CommandAPDU): ResponseAPDU {
        val body = command.data ?: ByteArray(0)
        // spec-cite BSI TR-03110 part 3 §B.11.1 — the password reference data
        // object of an MSE:Set AT for PACE. Its presence is what distinguishes a
        // PACE template from the signing one, which carries a key reference.
        val reference = dataObject(body, TAG_PASSWORD_REFERENCE)
        if (reference != null && reference.isNotEmpty()) {
            chip.beginCeremony(reference[0])
            announcedCredentials.add(reference[0])
        }
        return ResponseAPDU(ByteArray(0), StatusWord.success)
    }

    private fun generalAuthenticate(command: CommandAPDU): ResponseAPDU {
        val sent = unwrapDO(TAG_DYNAMIC_AUTHENTICATION_DATA, command.data ?: ByteArray(0))
        val answer = chip.answer(sent)
        chip.establishedKeys?.let {
            pendingSession = ChipSecureMessaging(it.first, it.second)
            completedPACERuns += 1
            chip.clearEstablishedKeys()
        }
        return ResponseAPDU(
            wrapDO(TAG_DYNAMIC_AUTHENTICATION_DATA, answer),
            StatusWord.success,
        )
    }

    companion object {
        /** The identifier a file is keyed by, which is what SELECT carries. */
        fun hexOf(identifier: ByteArray): String = identifier.joinToString("") { "%02X".format(it) }

        private const val BYTE_MASK = 0xFF

        /** spec-cite ISO 7816-4 §11.2.2 — the SELECT instruction byte. */
        private const val INSTRUCTION_SELECT: Byte = 0xA4.toByte()

        /** spec-cite ISO 7816-4 §11.2.3 — the READ BINARY instruction byte. */
        private const val INSTRUCTION_READ_BINARY: Byte = 0xB0.toByte()

        /** spec-cite ISO 7816-4 §11.5.11 — MANAGE SECURITY ENVIRONMENT. */
        private const val INSTRUCTION_MSE: Byte = 0x22

        /** spec-cite ISO 7816-4 §11.5.6 — VERIFY. */
        private const val INSTRUCTION_VERIFY: Byte = 0x20

        /** spec-cite ISO 7816-8 §5.4 — CHANGE REFERENCE DATA. */
        private const val INSTRUCTION_CHANGE_REFERENCE_DATA: Byte = 0x24

        /** spec-cite ISO 7816-8 §5.2 — PERFORM SECURITY OPERATION. */
        private const val INSTRUCTION_PSO: Byte = 0x2A

        /** spec-cite ISO 7816-8 §5.9 — GENERAL AUTHENTICATE. */
        private const val INSTRUCTION_GENERAL_AUTHENTICATE: Byte = 0x86.toByte()

        /** spec-cite BSI TR-03110 part 3 §B.11.1 — the password reference tag. */
        const val TAG_PASSWORD_REFERENCE = 0x83

        /**
         * spec-cite BSI TR-03110 part 3 §B.11 — the dynamic authentication data
         * container every GENERAL AUTHENTICATE of PACE travels inside.
         */
        const val TAG_DYNAMIC_AUTHENTICATION_DATA = 0x7C

        /**
         * The value of the first data object carrying [tag], or null.
         *
         * TOLERANT ON PURPOSE, unlike the library's own `unwrapDO`: this reads a
         * buffer whose shape is part of what is under test, so it walks past the
         * objects it was not asked for rather than refusing the whole thing.
         */
        fun dataObject(body: ByteArray, tag: Int): ByteArray? {
            var index = 0
            while (index < body.size) {
                val here = body[index].toInt() and BYTE_MASK
                val (length, fieldSize) = asn1Length(body, from = index + 1)
                val start = index + 1 + fieldSize
                if (start + length > body.size) return null
                if (here == (tag and BYTE_MASK)) return body.copyOfRange(start, start + length)
                index = start + length
            }
            return null
        }
    }
}

/**
 * THE CHIP'S HALF OF THE PACE CEREMONY, RUN FOR REAL.
 *
 * spec-cite BSI TR-03110 part 3 §3.2 — the four steps, from the chip's side: it
 * sends an enciphered nonce, maps it with the terminal, agrees ephemeral keys
 * over the mapped parameters, and exchanges authentication tokens.
 *
 * **IT REFUSES A TERMINAL WHOSE TOKEN DOES NOT VERIFY**, which is what makes the
 * ceremony test evidence rather than a rehearsal: a terminal that MACed the
 * wrong point, derived a session key from the wrong secret, or sent its data
 * objects under the wrong tags cannot get past step four.
 *
 * The two ephemeral scalars are DRAWN AT RANDOM on both sides, so the terminal
 * takes its production code path — `PACEPrivateKeySource.random` — rather than
 * the replayable seam.
 */
class PACEChip(private val cardAccess: CardAccess, private val nonce: ByteArray, passwords: Map<Byte, ByteArray>) {

    private val passwords = passwords.mapValues { it.value.copyOf() }
    private val info = cardAccess.paceInfo ?: throw AssertionError("the synthesised EF.CardAccess offers no PACE")
    private val oid = info.getObjectIdentifier()
    private val cipherAlgorithm = info.getCipherAlgorithm()
    private val keyLength = info.getKeyLength()
    private val generator = SecureMessagingSessionKeyGenerator()

    /**
     * A handler held ONLY to compute authentication tokens, which is an internal
     * function taking every input as an argument. Its channel is never used.
     */
    private val tokens = PACEHandler(cardAccess, RefusingChannel)

    private var reference: Byte = 0
    private var round = 0
    private var mappingKey: EllipticCurveKeyPair? = null
    private var ephemeralKey: EllipticCurveKeyPair? = null
    private var terminalEphemeralPoint: ECPoint? = null
    private var checksumKey: ByteArray? = null
    private var encryptionKey: ByteArray? = null

    /** The session keys, once the ceremony has just completed. Read once. */
    var establishedKeys: Pair<ByteArray, ByteArray>? = null
        private set

    fun clearEstablishedKeys() {
        establishedKeys = null
    }

    /** MSE:Set AT arrived: a new ceremony begins, with this password reference. */
    fun beginCeremony(passwordReference: Byte) {
        reference = passwordReference
        round = 0
        mappingKey = null
        ephemeralKey = null
        terminalEphemeralPoint = null
        establishedKeys = null
    }

    /** Answers one GENERAL AUTHENTICATE, given the dynamic authentication data. */
    fun answer(sent: ByteArray): ByteArray {
        round += 1
        return when (round) {
            1 -> encryptedNonce()
            2 -> mapNonce(sent)
            3 -> agreeKeys(sent)
            4 -> mutuallyAuthenticate(sent)
            else -> throw AssertionError("the terminal made a fifth round trip")
        }
    }

    /**
     * spec-cite BSI TR-03110 part 3 §3.2.1 — the chip enciphers its nonce under
     * K_pi with a ZERO initialisation vector.
     * spec-cite BSI TR-03110 part 3 §A.2.3 — K_pi is the key derivation function
     * at counter three over the password, bound to the password reference.
     */
    private fun encryptedNonce(): ByteArray {
        val password = passwords[reference]
            ?: throw AssertionError("the terminal announced a credential this card does not know")
        val paceKey = generator.deriveKey(
            password,
            cipherAlgorithm,
            keyLength,
            null,
            SecureMessagingSessionKeyGenerator.Mode.pace,
            reference,
        )
        mappingKey = EllipticCurveKeyPair.generate(info.domainParametersForCurve())
        return wrapDO(PACEHandler.TAG_ENCRYPTED_NONCE, aesEncrypt(paceKey, nonce, ByteArray(AES_BLOCK_SIZE)))
    }

    /**
     * spec-cite BSI TR-03110 part 3 §3.2.2 — Generic Mapping: both sides
     * anonymously agree H, and the mapped generator is s·G + H.
     */
    private fun mapNonce(sent: ByteArray): ByteArray {
        val standard = info.domainParametersForCurve()
        val key = checkNotNull(mappingKey)
        val terminalPoint = standard.curve.decodePoint(
            unwrapDO(PACEHandler.TAG_TERMINAL_MAPPING_DATA, sent),
        )
        val h = key.mappingPoint(terminalPoint)
        val mappedGenerator = standard.g.multiply(BigInteger(1, nonce)).add(h).normalize()
        val mapped = ECDomainParameters(standard.curve, mappedGenerator, standard.n, standard.h)
        ephemeralKey = EllipticCurveKeyPair.generate(mapped)
        return wrapDO(PACEHandler.TAG_CHIP_MAPPING_DATA, key.encodedPublicPoint)
    }

    /**
     * spec-cite BSI TR-03110 part 3 §3.2.3 — ephemeral keys over the MAPPED
     * parameters, and the shared secret is the agreed point's x-coordinate.
     * spec-cite BSI TR-03110 part 3 §A.2.3 — the session keys are the derivation
     * at counters one and two over that secret.
     */
    private fun agreeKeys(sent: ByteArray): ByteArray {
        val key = checkNotNull(ephemeralKey)
        val terminalPoint = key.parameters.curve.decodePoint(
            unwrapDO(PACEHandler.TAG_TERMINAL_EPHEMERAL_KEY, sent),
        )
        terminalEphemeralPoint = terminalPoint
        val shared = key.sharedSecret(terminalPoint)
        encryptionKey = generator.deriveKey(
            shared,
            cipherAlgorithm,
            keyLength,
            null,
            SecureMessagingSessionKeyGenerator.Mode.encryption,
            null,
        )
        checksumKey = generator.deriveKey(
            shared,
            cipherAlgorithm,
            keyLength,
            null,
            SecureMessagingSessionKeyGenerator.Mode.mac,
            null,
        )
        return wrapDO(PACEHandler.TAG_CHIP_EPHEMERAL_KEY, key.encodedPublicPoint)
    }

    /**
     * spec-cite BSI TR-03110 part 3 §3.2.4 — each party MACs the key it RECEIVED.
     * **The terminal's token is CHECKED**, so a terminal that authenticated the
     * wrong point, or derived the session keys from the wrong secret, is refused
     * here rather than quietly agreed with.
     */
    private fun mutuallyAuthenticate(sent: ByteArray): ByteArray {
        val macKey = checkNotNull(checksumKey)
        val mine = checkNotNull(ephemeralKey)
        val theirs = checkNotNull(terminalEphemeralPoint)

        val received = unwrapDO(PACEHandler.TAG_TERMINAL_TOKEN, sent)
        val expected = tokens.generateAuthenticationToken(oid, cipherAlgorithm, mine.publicPoint, macKey)
        if (!received.contentEquals(expected)) {
            throw AssertionError("the terminal's authentication token does not verify")
        }
        establishedKeys = Pair(checkNotNull(encryptionKey), macKey)
        return wrapDO(
            PACEHandler.TAG_CHIP_TOKEN,
            tokens.generateAuthenticationToken(oid, cipherAlgorithm, theirs, macKey),
        )
    }

    private object RefusingChannel : PACEChannel {
        override suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?): Unit =
            throw AssertionError("the chip's token helper must never reach a channel")

        override suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ByteArray =
            throw AssertionError("the chip's token helper must never reach a channel")

        override fun installSecureMessaging(
            algorithm: SecureMessagingAlgorithm,
            ksenc: ByteArray,
            ksmac: ByteArray,
            ssc: ByteArray,
        ): Unit = throw AssertionError("the chip's token helper must never reach a channel")
    }
}

/**
 * SECURE MESSAGING FROM THE CARD'S SIDE — the inverse of the library's, written
 * against the same clauses rather than over the library's code.
 *
 * `SecureMessaging` protects commands and unprotects responses, because that is
 * the TERMINAL'S half. A card does the other half, and there is no way to
 * exercise the terminal's half end to end without something that performs it.
 * This does.
 *
 * spec-cite ICAO Doc 9303 part 11 §9.8 — the whole of secure messaging, which
 * is what this performs from the other side.
 *
 * **IT IS EVIDENCE PRECISELY BECAUSE IT IS THE OTHER DIRECTION.** A test that
 * used `SecureMessaging` to check `SecureMessaging` would be the
 * symmetric-agreement shape war-council.yaml names — two implementations
 * computing the same wrong answer and agreeing. This recomputes the checksum
 * from the clause and REFUSES a command whose checksum does not verify, so a
 * terminal that authenticated the wrong octets, or advanced its counter at the
 * wrong moment, cannot get past it.
 */
class ChipSecureMessaging(encryptionKey: ByteArray, checksumKey: ByteArray) {

    private val ksenc = encryptionKey.copyOf()
    private val ksmac = checksumKey.copyOf()
    private val ssc = ByteArray(AES_BLOCK_SIZE)

    /**
     * Verifies and opens a protected command.
     *
     * spec-cite ICAO Doc 9303 part 11 §9.8.3 and §9.8.5.1 — the checksum covers
     * the send sequence counter, the masked and padded header, DO'87' and DO'97',
     * the whole concatenation padded again.
     */
    fun unprotectCommand(command: CommandAPDU): CommandAPDU {
        advance()
        val body = command.data ?: ByteArray(0)
        val header = pad(byteArrayOf(command.cla, command.ins, command.p1, command.p2), AES_BLOCK_SIZE)

        val do87 = objectAt(body, TAG_DO87)
        val do97 = objectAt(body, TAG_DO97)
        val do8e = objectAt(body, TAG_DO8E)
            ?: throw AssertionError("a protected command arrived carrying no checksum")

        val authenticated = pad(ssc + header + (do87 ?: ByteArray(0)) + (do97 ?: ByteArray(0)), AES_BLOCK_SIZE)
        val expected = mac(SecureMessagingAlgorithm.aes, ksmac, authenticated).copyOfRange(0, CHECKSUM_LENGTH)
        if (!expected.contentEquals(valueOf(do8e))) {
            throw AssertionError("the terminal's command checksum does not verify")
        }

        val data = do87?.let {
            // spec-cite ICAO Doc 9303 part 11 §9.8.4 — the value of DO'87' opens
            // with the padding-content indicator, which is not part of the
            // cryptogram.
            val value = valueOf(it)
            unpad(aesDecrypt(ksenc, value.copyOfRange(1, value.size), initialisationVector()))
        }
        return CommandAPDU(
            // spec-cite ICAO Doc 9303 part 11 §9.8.5.1 — bits b4 and b3 of the
            // class byte signal secure messaging, and are cleared to recover the
            // command the terminal meant.
            cla = (command.cla.toInt() and SECURE_MESSAGING_CLASS_BITS.inv()).toByte(),
            ins = command.ins,
            p1 = command.p1,
            p2 = command.p2,
            data = data,
            le = do97?.let { decodeExpectedLength(valueOf(it)) },
        )
    }

    /**
     * spec-cite ICAO Doc 9303 part 11 §9.8.5.2 — the protected response carries
     * an optional DO'87', a mandatory DO'99' and a mandatory DO'8E'. Its OUTER
     * status word reports the secure messaging outcome, never the command's.
     */
    fun protectResponse(response: ResponseAPDU): ResponseAPDU {
        advance()
        val data = response.data
        val do87 = if (data.isEmpty()) {
            ByteArray(0)
        } else {
            // spec-cite ICAO Doc 9303 part 11 §9.8.4 — the padding-content
            // indicator opens the value of DO'87'.
            val cryptogram = aesEncrypt(ksenc, pad(data, AES_BLOCK_SIZE), initialisationVector())
            wrapDO(TAG_DO87, byteArrayOf(PADDING_CONTENT_INDICATOR) + cryptogram)
        }
        val do99 = wrapDO(TAG_DO99, byteArrayOf(response.sw1, response.sw2))
        val checksum = mac(SecureMessagingAlgorithm.aes, ksmac, pad(ssc + do87 + do99, AES_BLOCK_SIZE))
        val do8e = wrapDO(TAG_DO8E, checksum.copyOfRange(0, CHECKSUM_LENGTH))
        return ResponseAPDU(do87 + do99 + do8e, StatusWord.success)
    }

    /**
     * spec-cite ICAO Doc 9303 part 11 §9.8.7 — the counter advances before every
     * command and before every response, carrying across its FULL width.
     */
    private fun advance() {
        for (index in ssc.indices.reversed()) {
            val sum = (ssc[index].toInt() and BYTE_MASK) + 1
            ssc[index] = sum.toByte()
            if (sum <= BYTE_MASK) break
        }
    }

    /** spec-cite ICAO Doc 9303 part 11 §9.8.6.1 — the AES initialisation vector. */
    private fun initialisationVector(): ByteArray = aesECBEncrypt(ksenc, ssc)

    /** The whole data object carrying [tag], tag and length included, or null. */
    private fun objectAt(body: ByteArray, tag: Int): ByteArray? {
        var index = 0
        while (index < body.size) {
            val here = body[index].toInt() and BYTE_MASK
            val (length, fieldSize) = asn1Length(body, from = index + 1)
            val end = index + 1 + fieldSize + length
            if (end > body.size) return null
            if (here == tag) return body.copyOfRange(index, end)
            index = end
        }
        return null
    }

    private fun valueOf(dataObject: ByteArray): ByteArray {
        val (length, fieldSize) = asn1Length(dataObject, from = 1)
        return dataObject.copyOfRange(1 + fieldSize, 1 + fieldSize + length)
    }

    /**
     * spec-cite ISO/IEC 7816-4 §5.1 — a one-octet Le of zero means 256 and a
     * two-octet one of zero means 65536.
     */
    private fun decodeExpectedLength(encoded: ByteArray): Int = when (encoded.size) {
        1 -> (encoded[0].toInt() and BYTE_MASK).let { if (it == 0) SHORT_LE_CEILING else it }
        2 -> (((encoded[0].toInt() and BYTE_MASK) shl Byte.SIZE_BITS) or (encoded[1].toInt() and BYTE_MASK))
            .let { if (it == 0) EXTENDED_LE_CEILING else it }
        else -> throw AssertionError("DO'97' is neither one octet nor two")
    }

    private companion object {
        private const val BYTE_MASK = 0xFF

        /** spec-cite ICAO Doc 9303 part 11 §9.8.4 — the enciphered data object. */
        const val TAG_DO87 = 0x87

        /** spec-cite ICAO Doc 9303 part 11 §9.8.4 — the expected length object. */
        const val TAG_DO97 = 0x97

        /** spec-cite ICAO Doc 9303 part 11 §9.8.4 — the processing status object. */
        const val TAG_DO99 = 0x99

        /** spec-cite ICAO Doc 9303 part 11 §9.8.4 — the checksum object. */
        const val TAG_DO8E = 0x8E

        /** spec-cite ICAO Doc 9303 part 11 §9.8.4 — the padding-content indicator. */
        const val PADDING_CONTENT_INDICATOR: Byte = 0x01

        /** spec-cite ICAO Doc 9303 part 11 §9.8.5.1 — the secure messaging class bits. */
        const val SECURE_MESSAGING_CLASS_BITS = 0x0C

        /** spec-cite ICAO Doc 9303 part 11 §9.8.3 — the checksum is eight octets. */
        const val CHECKSUM_LENGTH = 8

        /** spec-cite ISO/IEC 7816-4 §5.1 — the short and extended Le ceilings. */
        const val SHORT_LE_CEILING = 256

        const val EXTENDED_LE_CEILING = 65536
    }
}
