/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.session

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.asn1Length
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.core.leadingEncodedObject
import io.github.steliyanh.eidkit.core.trimEnd
import io.github.steliyanh.eidkit.core.unwrapDO
import io.github.steliyanh.eidkit.core.wrapDO
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.FileSelectionMode
import io.github.steliyanh.eidkit.profile.ProfileCredential
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.ProfileFile
import io.github.steliyanh.eidkit.profile.StatusWordMapping
import io.github.steliyanh.eidkit.profile.StatusWordPattern
import io.github.steliyanh.eidkit.profile.StatusWordTable
import io.github.steliyanh.eidkit.protocols.PACEChannel
import io.github.steliyanh.eidkit.protocols.PACEHandler
import io.github.steliyanh.eidkit.protocols.SecureMessaging
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportChain
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import io.github.steliyanh.eidkit.transport.wrappers.TranscriptEntry
import org.bouncycastle.asn1.ASN1ObjectIdentifier

/**
 * How a chunked READ BINARY degrades when the link cannot sustain the first
 * chunk size.
 *
 * The predecessors diverged here: iOS had a fallback and Android had none, so Android failed on a device with a small `maxTransceiveLength`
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
 * @throws io.github.steliyanh.eidkit.core.CardError for card-side failures.
 * @throws io.github.steliyanh.eidkit.core.TransportError, UNCHANGED, from the link below.
 *   That a `TransportError` reaches the caller unwrapped is a property this
 *   layer must hold; see `CardTransport.transceive`.
 */
public class CardSession(public val profile: CardProfile, private val chain: CardTransportChain) : PACEChannel {
    private var readPolicy: ChunkedReadPolicy = ChunkedReadPolicy()

    /**
     * Builds a session over a transport, assembling the decorator chain for it.
     *
     * Mirrors the twin's convenience initialiser, and is what [io.github.steliyanh.eidkit.operations.EIDReader]
     * constructs inside a `withTransport` body. The chain-taking primary
     * constructor stays, because a test that wants to reach into a particular
     * stage needs to have built the chain itself.
     */
    public constructor(profile: CardProfile, transport: CardTransport, recording: Boolean = false) :
        this(profile, CardTransportChain(transport, recording = recording))

    /**
     * The PACE engine, once EF.CardAccess has been parsed.
     *
     * SESSION STATE, and internal for the same reason [establishedCredentials]
     * is session state: it carries the parameters the card advertised, which
     * later steps — challenge hashing above all — are derived from. The native
     * `parseCardAccess` operation writes it and the native `pace` and
     * `hashChallenge` operations read it. Nothing outside this module may.
     */
    internal var paceHandler: PACEHandler? = null

    /** Empty unless the chain was built with recording on. */
    public val transcript: List<TranscriptEntry> get() = chain.recorder?.transcript.orEmpty()

    /**
     * Tells the recorder, if there is one, that [value] is a credential.
     *
     * THIS IS THE PROVENANCE SEAM, AND IT REPLACED AN INSTRUCTION DENYLIST.
     * `RecordingWrapper` used to decide what a command CONTAINED from what a
     * command WAS — three instruction bytes, which missed every credential a
     * profile placed in some other step, missed one of the standard's own two
     * VERIFY encodings, and blanked bodies that carried no password at all. What a
     * value IS, is known here and by `StepInterpreter`, and nowhere else; so it is
     * said here rather than guessed there.
     *
     * A no-op when the session was not built with recording on, which is every
     * production session.
     */
    internal fun markCredentialValue(value: ByteArray) {
        chain.recorder?.redactValue(value)
    }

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

    /**
     * Hands the session keys PACE derived to the chain's secure messaging stage.
     * Called ONCE, on success, and never from inside a send path.
     *
     * The whole reason the decorator chain exists is that this is a WRAPPER and
     * not an `if`: both predecessors wrote `secureMessaging?.let { ... }` inside
     * their send methods, and one call site that forgot would have put an APDU on
     * the wire in the clear with nothing to say so.
     *
     * KEY MATERIAL, NOT A [SecureMessaging]. Nothing here ever holds one: the
     * wrapper constructs the object it will use and keeps the only reference,
     * which is what makes its exclusion cover the counter it protects. See
     * `SecureMessagingWrapper.install`.
     */
    override fun installSecureMessaging(
        algorithm: SecureMessagingAlgorithm,
        ksenc: ByteArray,
        ksmac: ByteArray,
        ssc: ByteArray,
    ) {
        chain.secureMessaging.install(algorithm, ksenc, ksmac, ssc)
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
     * @throws io.github.steliyanh.eidkit.profile.ProfileError.RequiredCapabilityMissing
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
    //
    // The instruction bytes below are ISO 7816-4 and ISO 7816-8, generic to
    // every card that speaks them, and each carries the clause it comes from.
    // EVERYTHING CARD-SPECIFIC ARRIVES FROM THE PROFILE — which file, which key
    // reference, which P1 and P2 a particular applet wants. Nothing here knows
    // any of it, and the constants gate is what keeps that true.

    /**
     * Sends one command and turns its status word into a typed error.
     *
     * ## PRECEDENCE: STEP-LOCAL, THEN THE PROFILE'S TABLE, THEN ISO
     *
     * [accepting] names status words this step treats as success in addition to
     * the normal-processing one; [overrides] are the step's own
     * reinterpretations, and they outrank the profile's table, which outranks
     * the generic ISO meanings.
     *
     * **THE STEP-LOCAL TABLE IS BUILT WITH `includeISODefaults = false`, AND
     * THAT IS THE WHOLE OF THE ORDERING.** The twin shipped the opposite: its
     * step table was built with the defaulted initialiser, which merges the ISO
     * meanings in, so a step that overrode ONE status word answered for EVERY
     * other one out of the generic table — and the profile's own table, which is
     * supposed to outrank ISO, was never reached for any of them. One override
     * silently inverted the precedence for everything it did not mention.
     *
     * A step-local table that does not match returns
     * [CardError.UnexpectedStatusWord], which is its way of saying "not mine";
     * that case falls through to the profile rather than being thrown.
     *
     * @throws io.github.steliyanh.eidkit.core.CardError when the status word maps to one.
     * @throws io.github.steliyanh.eidkit.core.TransportError, unchanged, from the link.
     */
    public suspend fun transmit(
        command: CommandAPDU,
        accepting: List<StatusWordPattern> = emptyList(),
        overrides: List<Pair<StatusWordPattern, StatusWordMapping>> = emptyList(),
    ): ResponseAPDU {
        val response = chain.transport.transceive(command)
        val statusWord = response.statusWord
        if (statusWord.isSuccess || accepting.any { it.matches(statusWord) }) {
            return response
        }
        if (overrides.isNotEmpty()) {
            val stepLocal = StatusWordTable(overrides, includeISODefaults = false).error(statusWord)
            if (stepLocal != null && stepLocal !is CardError.UnexpectedStatusWord) {
                throw stepLocal
            }
        }
        profile.statusWords.error(statusWord)?.let { throw it }
        return response
    }

    /**
     * SELECT.
     *
     * A file selected `under` another selects its parent FIRST, with no
     * step-local acceptance of its own: the step's `expectSw` and `onSw` describe
     * what the step's OWN file may answer, and applying them to a parent
     * selection would let a step accept a failure it never named. The twin
     * selects the parent the same way and for the same reason.
     */
    public suspend fun select(
        file: ProfileFile,
        accepting: List<StatusWordPattern> = emptyList(),
        overrides: List<Pair<StatusWordPattern, StatusWordMapping>> = emptyList(),
    ): ResponseAPDU {
        file.under?.let { select(profile.file(it)) }
        // spec-cite ISO 7816-4 §11.2.2, table 62 — the SELECT selection controls.
        // P1 says what the data field identifies and P2 what to return; both are
        // the standard's own and are identical for every ISO 7816-4 card.
        val p1: Byte
        val p2: Byte
        val identifier = file.identifier
        when (file.mode) {
            FileSelectionMode.masterFile -> {
                // spec-cite ISO 7816-4 §5.3.1.1 — the reserved master file
                // identifier, which every ISO 7816-4 card shares and no card
                // chooses. Supplied in the data field rather than sent as the
                // bare "select MF with an empty data field" of ICAO 9303 part
                // 10, which some cards answer 9000 to without selecting
                // anything.
                p1 = 0x00
                p2 = 0x0C
            }
            FileSelectionMode.fileIdentifier, FileSelectionMode.path -> {
                // spec-cite ISO 7816-4 §11.2.2 — select by path from the master
                // file, returning no file control information.
                p1 = 0x08
                p2 = 0x00
            }
            FileSelectionMode.dedicatedFile -> {
                // spec-cite ISO 7816-4 §11.2.2 — select by dedicated file name.
                p1 = 0x00
                p2 = 0x00
            }
        }
        // spec-cite ISO 7816-4 §5.3.1.1 — the reserved master file identifier.
        val masterFileIdentifier = byteArrayOf(0x3F, 0x00)
        val body = if (file.mode == FileSelectionMode.masterFile && identifier.isEmpty()) {
            masterFileIdentifier
        } else {
            identifier
        }
        // spec-cite ISO 7816-4 §11.2.2 — the SELECT instruction byte.
        val command = CommandAPDU(cla = 0x00, ins = 0xA4.toByte(), p1 = p1, p2 = p2, data = body, le = null)
        return transmit(command, accepting, overrides)
    }

    /**
     * READ BINARY, in chunks sized by the current [ChunkedReadPolicy].
     *
     * Reads the first four octets to learn the structure's length from its BER
     * header, then reads the remainder at the policy's chunk size.
     *
     * ## THREE WAYS A CARD CAN END THIS, AND ALL THREE ARE TYPED
     *
     *  * a header too short to carry a length — the source this replaces sliced
     *    it unconditionally and trapped;
     *  * a chunk of no octets while octets are still claimed, which is a card
     *    that will never finish;
     *  * an offset past what two octets can address.
     *
     * **THE OFFSET CHECK IS STRICTER HERE THAN ON THE TWIN, AND DELIBERATELY.**
     * The twin renders the offset through a hexadecimal helper and then asks
     * whether it produced at least two octets, which it always does — so the
     * guard cannot fire, and a file longer than two octets can address would have
     * its offset silently truncated to the HIGH pair. This platform compares the
     * offset against what the two P1/P2 octets can express, so the check the twin
     * intended actually happens. The error and its wording are the twin's.
     *
     * @throws CardError.MalformedResponse for all three.
     */
    public suspend fun readBinary(): ByteArray {
        // spec-cite ISO 7816-4 §11.2.3 — the READ BINARY command header, and
        // §5.1 for the extended-length field asking for four octets.
        val headerCommand = CommandAPDU.fromRawEncoding(
            byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, 0x00, 0x00, 0x04),
        )
        var response = transmit(headerCommand)
        var chunk = response.data
        if (chunk.size < HEADER_OCTETS) {
            throw CardError.MalformedResponse("READ BINARY header is shorter than four bytes")
        }

        // The header is <tag><length><nextTag>; the total is the decoded length
        // plus the octets the header itself occupied.
        val (length, lengthFieldSize) = asn1Length(chunk.copyOfRange(1, HEADER_OCTETS))
        var remaining = length
        var amountRead = lengthFieldSize + 1
        val collected = java.io.ByteArrayOutputStream()
        collected.write(chunk, 0, amountRead)

        while (remaining > 0) {
            val policy = readPolicy
            val readAmount = if (policy.chunkSize != WHOLE_SHORT_RESPONSE && remaining < policy.chunkSize) {
                remaining
            } else {
                policy.chunkSize
            }
            if (amountRead > MAXIMUM_READ_OFFSET) {
                throw CardError.MalformedResponse("read offset exceeds two bytes")
            }
            // spec-cite ISO 7816-4 §11.2.3 — with bit 8 of P1 at zero, P1 and P2
            // are the offset into the file, most significant octet first.
            val command = CommandAPDU(
                cla = 0x00,
                ins = 0xB0.toByte(),
                p1 = (amountRead shr Byte.SIZE_BITS).toByte(),
                p2 = amountRead.toByte(),
                data = null,
                le = readAmount,
            )
            response = transmit(command)
            chunk = response.data
            if (chunk.isEmpty()) {
                throw CardError.MalformedResponse("READ BINARY returned no data with $remaining remaining")
            }
            collected.write(chunk, 0, chunk.size)
            remaining -= chunk.size
            amountRead += chunk.size
        }
        return collected.toByteArray()
    }

    /**
     * READ BINARY for the whole file in one extended-length command.
     *
     * A card that answers a whole-file read pads the response out to the
     * length that was asked for. When the file is one BER object, as a
     * certificate is, it is cut at the length the object declares, so an
     * object that ends in a zero octet keeps it. Anything else has its trailing
     * zero octets trimmed, which is all that can be done without a length.
     */
    public suspend fun readBinaryWholeFile(): ByteArray {
        // spec-cite ISO 7816-4 §11.2.3 and §5.1 — READ BINARY at offset zero
        // with an extended Le of zero, which asks for as much as the extended
        // form can carry.
        val command = CommandAPDU.fromRawEncoding(
            byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
        )
        val data = transmit(command).data
        return leadingEncodedObject(data) ?: data.trimEnd()
    }

    /** MANAGE SECURITY ENVIRONMENT. */
    public suspend fun manageSecurityEnvironment(p1: Byte, p2: Byte, keyReference: ByteArray): ResponseAPDU {
        // spec-cite ISO 7816-4 §11.5.11, table 55 — tag 0x84 is the key
        // reference data object of a control reference template. The TAG is the
        // standard's; the VALUE inside it comes from the profile.
        val body = wrapDO(TAG_KEY_REFERENCE, keyReference.copyOf())
        // spec-cite ISO 7816-4 §11.5.11 — the MANAGE SECURITY ENVIRONMENT
        // instruction byte.
        val command = CommandAPDU(cla = 0x00, ins = 0x22, p1 = p1, p2 = p2, data = body, le = null)
        return transmit(command)
    }

    /**
     * VERIFY.
     *
     * [value] is a PIN, a card access number or a PUK. It is copied on the way
     * in, because a `ByteArray` is a reference the caller still holds and this
     * one carries a secret to the card.
     */
    public suspend fun verify(credential: ProfileCredential, value: ByteArray): ResponseAPDU {
        // [value] IS THE VERIFICATION DATA, which for a password-protected card is
        // the password. Known here BY CONSTRUCTION — it is what this method's
        // argument means — so the recorder is told before the command is built,
        // rather than being left to recognise the instruction afterwards.
        markCredentialValue(value)
        // spec-cite ISO 7816-4 §11.5.6 — the VERIFY instruction byte, with P1 at
        // zero and P2 carrying the reference of the data to be verified. The
        // REFERENCE comes from the profile's credential entry.
        val command = CommandAPDU(
            cla = 0x00,
            ins = 0x20,
            p1 = 0x00,
            p2 = credential.keyReference,
            data = value.copyOf(),
            le = null,
        )
        return transmit(command)
    }

    /** CHANGE REFERENCE DATA. [data] carries a PIN and is copied in. */
    public suspend fun changeReferenceData(p1: Byte, p2: Byte, data: ByteArray): ResponseAPDU {
        // [data] IS THE REFERENCE DATA BEING STORED, which is the new password.
        // Known here by construction, for the same reason as [verify] above.
        markCredentialValue(data)
        // spec-cite ISO 7816-8 §5.4 — the CHANGE REFERENCE DATA instruction byte.
        val command = CommandAPDU(cla = 0x00, ins = 0x24, p1 = p1, p2 = p2, data = data.copyOf(), le = null)
        return transmit(command)
    }

    /** PERFORM SECURITY OPERATION. */
    public suspend fun performSecurityOperation(p1: Byte, p2: Byte, data: ByteArray, le: Int?): ResponseAPDU {
        // spec-cite ISO 7816-8 §5.2 — the PERFORM SECURITY OPERATION
        // instruction byte.
        val command = CommandAPDU(cla = 0x00, ins = 0x2A, p1 = p1, p2 = p2, data = data.copyOf(), le = le)
        return transmit(command)
    }

    /**
     * MSE:Set AT for PACE.
     *
     * spec-cite BSI TR-03110 part 3 §B.11.1 — P1 and P2 select "set, for
     * authentication" and are FIXED BY THE SPECIFICATION for every PACE-capable
     * card. They are protocol, not card configuration, and so are not
     * profile-driven. The data objects are the protocol object identifier, the
     * password reference and the domain parameter identifier; only the password
     * reference VALUE is card knowledge, and it arrives as a parameter.
     *
     * **THE DOMAIN PARAMETER OBJECT IS OMITTED WHEN THE CARD ADVERTISED NONE.**
     * The twin takes a non-optional identifier because its `PACEInfo` defaults
     * one; this platform's `PACEInfo.getDomainId()` reports absence as null, and
     * sending a made-up identifier would be this library inventing a value it
     * was never told.
     */
    override suspend fun setAuthenticationTemplate(oid: String, keyReference: Byte, domainId: Int?) {
        // spec-cite BSI TR-03110 part 3 §B.11.1 — the cryptographic mechanism
        // reference (0x80), the password reference (0x83) and the domain
        // parameter identifier (0x84), in that order.
        val oidBytes = oidToBytes(oid, replaceTag = true)
        val passwordBytes = wrapDO(TAG_PASSWORD_REFERENCE, byteArrayOf(keyReference))
        val domainBytes = domainId?.let { wrapDO(TAG_DOMAIN_PARAMETER, byteArrayOf(it.toByte())) } ?: ByteArray(0)
        // spec-cite BSI TR-03110 part 3 §B.11.1 — MSE:Set AT for PACE.
        val command = CommandAPDU(
            cla = 0x00,
            ins = 0x22,
            p1 = 0xC1.toByte(),
            p2 = 0xA4.toByte(),
            data = oidBytes + passwordBytes + domainBytes,
            le = null,
        )
        // THE RETRY COUNTER IS A WARNING HERE, NOT A FAILURE. MSE:Set AT
        // announces which password PACE will use, and a card answers it with
        // that password's remaining attempts when they are fewer than the
        // initial count. Nothing has been verified yet, so it cannot mean the
        // password was wrong. Treating it as `WrongPin` meant that after ONE
        // mistyped PIN this library refused to try the PIN again at all, and
        // when one attempt was left it told the holder their PIN was wrong when
        // the card had not been asked.
        //
        // spec-cite BSI TR-03110 part 3 §B.11.1 — MSE:Set AT for PACE may
        // answer with the password's retry counter.
        // spec-cite ISO 7816-4 §5.1.3, table 6 — SW1 63 with SW2 CX is a
        // warning carrying a counter X.
        val response = transmit(command, accepting = listOf(RETRY_COUNTER_WARNING))
        if (RETRY_COUNTER_WARNING.matches(response.statusWord)) {
            val attemptsLeft = response.statusWord.sw2.toInt() and 0x0F
            when (attemptsLeft) {
                // No attempt left: nothing PACE could do would succeed.
                0 -> throw CardError.AuthenticationMethodBlocked
                // One attempt left: the PIN is suspended until PACE with the
                // CAN has succeeded. A suspended password is not tried, so the
                // last attempt is never spent from here.
                1 -> throw CardError.PinSuspended
                else -> Log.transport.debug { "PACE: the card reports $attemptsLeft attempts left; continuing" }
            }
        }
    }

    /**
     * GENERAL AUTHENTICATE, with the dynamic authentication data unwrapped from
     * its container.
     *
     * spec-cite ISO 7816-4 §5.1.1 — bit b5 of the class byte marks a command
     * that is not the last of a chain. Every PACE step but the last sets it.
     *
     * THE RETRY ON THE WRONG-LENGTH STATUS WORD IS THE SOURCE'S AND IS KEPT:
     * some cards refuse the requested length on the first authentication step
     * and accept a full short response instead. It is matched on
     * [CardError.UnexpectedStatusWord] and NOT on any message text, so a profile
     * that gives that status word a meaning of its own is not overridden by it.
     */
    override suspend fun generalAuthenticate(data: ByteArray, expectedLength: Int, isLast: Boolean): ByteArray {
        // spec-cite BSI TR-03110 part 3 §B.11 — the dynamic authentication data
        // container, tag 0x7C, which every step of PACE travels inside.
        val commandData = wrapDO(TAG_DYNAMIC_AUTHENTICATION_DATA, data.copyOf())
        // spec-cite ISO 7816-4 §5.1.1 — the command chaining bit in the class
        // byte, and ISO 7816-8 §5.9 for the GENERAL AUTHENTICATE instruction.
        val cla: Byte = if (isLast) 0x00 else 0x10
        val ins: Byte = 0x86.toByte()

        suspend fun send(le: Int): ByteArray {
            val command = CommandAPDU(
                cla = cla,
                ins = ins,
                p1 = 0x00,
                p2 = 0x00,
                data = commandData,
                le = le,
            )
            return unwrapDO(TAG_DYNAMIC_AUTHENTICATION_DATA, transmit(command).data)
        }

        return try {
            send(expectedLength)
        } catch (refused: CardError.UnexpectedStatusWord) {
            if (refused.statusWord.value != WRONG_LENGTH_STATUS_WORD) {
                throw refused
            }
            Log.transport.debug { "the card refused the requested length; retrying with a full short response" }
            send(WHOLE_SHORT_RESPONSE)
        }
    }

    /** Maps a status word through the profile's table. Null means success. */
    internal fun error(statusWord: StatusWord) = profile.statusWords.error(statusWord)

    private companion object {
        /**
         * A status word carrying a retry counter.
         *
         * spec-cite ISO 7816-4 §5.1.3, table 6 — SW1 63 with SW2 CX: a warning,
         * the counter in the low nibble.
         */
        private val RETRY_COUNTER_WARNING: StatusWordPattern = checkNotNull(StatusWordPattern.parse("63C?"))

        /** Operation preconditions are written `pace:<credential>` in the profile. */
        const val REQUIREMENT_PREFIX = "pace:"

        /** The BER header a chunked read learns a structure's length from. */
        const val HEADER_OCTETS = 4

        /**
         * spec-cite ISO 7816-4 §5.1 — the largest response a short Le can ask
         * for, written on the wire as zero. An exchange size, generic to every
         * ISO 7816-4 card, and the value a chunk policy is never trimmed below.
         */
        const val WHOLE_SHORT_RESPONSE = 256

        /** The largest file offset P1 and P2 together can address. */
        const val MAXIMUM_READ_OFFSET = 0xFFFF

        /**
         * spec-cite ISO 7816-4 §5.1.3, table 6 — the generic wrong-length status
         * word. It is the standard's own and no card reinterprets it here; a card
         * that does says so in its own profile, and this retry then does not run.
         */
        const val WRONG_LENGTH_STATUS_WORD = 0x6700

        /**
         * spec-cite ISO 7816-4 §11.5.11, table 55 — the key reference data
         * object of a control reference template.
         */
        const val TAG_KEY_REFERENCE = 0x84

        /**
         * spec-cite BSI TR-03110 part 3 §B.11.1 — the password reference and the
         * domain parameter identifier of an MSE:Set AT for PACE.
         */
        const val TAG_PASSWORD_REFERENCE = 0x83

        const val TAG_DOMAIN_PARAMETER = 0x84

        /**
         * spec-cite BSI TR-03110 part 3 §B.11 — the dynamic authentication data
         * container every GENERAL AUTHENTICATE of PACE travels inside.
         */
        const val TAG_DYNAMIC_AUTHENTICATION_DATA = 0x7C
    }
}

/**
 * A protocol object identifier, DER encoded, optionally re-tagged.
 *
 * Mirrors the twin's `oidToBytes`. MSE:Set AT carries the identifier under the
 * cryptographic mechanism reference tag rather than under the universal OBJECT
 * IDENTIFIER tag, so the leading octet is replaced rather than the value being
 * re-wrapped — which is what the standard's encoding actually is and what every
 * card expects.
 *
 * spec-cite BSI TR-03110 part 3 §B.11.1 — the cryptographic mechanism reference
 * tag, 0x80. spec-cite ISO/IEC 8825-1 §8.19 — the OBJECT IDENTIFIER encoding it
 * replaces.
 */
private fun oidToBytes(oid: String, replaceTag: Boolean): ByteArray {
    val encoded = ASN1ObjectIdentifier(oid).encoded
    if (replaceTag && encoded.isNotEmpty()) {
        // spec-cite BSI TR-03110 part 3 §B.11.1 — the cryptographic mechanism
        // reference tag.
        encoded[0] = 0x80.toByte()
    }
    return encoded
}
