/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.operations

import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.PreWriteCheck
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.profile.cardFileValueThisLibraryCanVouchFor
import io.github.steliyanh.eidkit.profile.signatureThisLibraryCanVouchFor
import io.github.steliyanh.eidkit.protocols.SigningDigest
import io.github.steliyanh.eidkit.session.CardConnection
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.session.CardSessionStatus
import java.util.Base64

/**
 * What `signChallenge` returns.
 *
 * IT CARRIES DER BYTES, NOT PARSED CERTIFICATES, and deliberately: the
 * operations layer returns what the card gave it. A host that wants fields hands
 * those bytes to `CardCertificate`.
 *
 * THREAD SAFETY: safe to publish; arrays are copied in and out.
 */
public class SignedChallenge(signature: ByteArray, certificate: ByteArray, certificateChain: List<ByteArray>) {
    private val signatureStorage = signature.copyOf()
    private val certificateStorage = certificate.copyOf()
    private val chainStorage = certificateChain.map { it.copyOf() }

    public val signature: ByteArray get() = signatureStorage.copyOf()
    public val certificate: ByteArray get() = certificateStorage.copyOf()
    public val certificateChain: List<ByteArray> get() = chainStorage.map { it.copyOf() }

    public val signatureBase64: String get() = Base64.getEncoder().encodeToString(signatureStorage)
    public val certificateBase64: String get() = Base64.getEncoder().encodeToString(certificateStorage)
    public val certificateChainBase64: List<String>
        get() = chainStorage.map { Base64.getEncoder().encodeToString(it) }
}

/** What `readCertificateChain` returns. DER bytes, for the reason above. */
public class CertificateChain(certificate: ByteArray, chain: List<ByteArray>) {
    private val certificateStorage = certificate.copyOf()
    private val chainStorage = chain.map { it.copyOf() }

    public val certificate: ByteArray get() = certificateStorage.copyOf()
    public val chain: List<ByteArray> get() = chainStorage.map { it.copyOf() }

    public val certificateBase64: String get() = Base64.getEncoder().encodeToString(certificateStorage)
    public val chainBase64: List<String> get() = chainStorage.map { Base64.getEncoder().encodeToString(it) }
}

/**
 * Layer 4. The public API.
 *
 * Each operation is a NAMED STEP-LIST IN THE PROFILE, executed by the
 * interpreter. The methods below are conveniences over [run] that name the
 * standard operations and give their inputs names.
 *
 * ```kotlin
 * val transport = NFCCardTransport(isoDep)          // the host's own IsoDep
 * val reader = EIDReader(profile, DirectCardConnection(transport))
 * ```
 *
 * Only the transport's construction differs from iOS.
 *
 * ## IT CAN THROW THREE TYPES, AND THAT IS DELIBERATE
 *
 * `CardError`, `TransportError` AND `ProfileError`. **A host catching only
 * `CardError` will miss the other two.** That is a known and accepted limitation
 * of this revision, not an oversight (docs/API-NAMES.md §3.1): making it one
 * type means rewrapping a `TransportError` as `CardError.Transport(...)`, which
 * changes the value callers already catch.
 *
 * **This platform must make the SAME decision and document it the same way.** If
 * one platform quietly normalises to a single error type and the other does not,
 * a host written against one will silently mishandle failures on the other —
 * which is precisely the class of divergence this library exists to delete. If
 * this is ever changed, it changes on both platforms, in the same review, with a
 * major version.
 *
 * ## THREAD SAFETY (docs/API-NAMES.md §1.1)
 *
 * Safe to publish, with nothing asserted. This is the object a host stores in a
 * ViewModel and calls from a coroutine. Every property is a `val` of a type that
 * is itself publishable.
 *
 * ## THERE IS NO `recordTranscripts` ANY MORE
 *
 * ITS REMOVAL IS A FIX RATHER THAN A TIDY-UP. It switched a `RecordingWrapper`
 * into the chain, and this class exposed NO ACCESSOR for the transcript — so the
 * flag produced nothing a caller could read and, because the recorder sits ABOVE
 * secure messaging, captured the PIN and the new PIN in the clear on the way
 * past. It could only cost; it could not pay. A host that genuinely wants a
 * transcript builds `CardSession(profile, transport, recording = true)` itself
 * and holds the chain, which is where the recorder is reachable.
 */
public class EIDReader(public val profile: CardProfile, private val connection: CardConnection) {
    /**
     * Signs [challenge] with the card's signing key.
     *
     * @param challenge the challenge text. The signature is over [digest] of its
     *   UTF-8 octets, exactly as passed: nothing is prepended and this library
     *   constructs no DigestInfo.
     * @param can the card access number, where the card requires one before the
     *   PIN. The two PACE runs CHAIN: the second travels inside the first.
     * @param keyType HAS NO DEFAULT. The iOS predecessor hard-coded `.rsa` at
     *   both call sites, so a card shipping EC keys would have broken silently
     *   (`EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 9).
     * @param digest what the signature is OVER, and it is a parameter for the
     *   same kind of reason [keyType] is.
     *
     *   THIS USED TO COME FROM THE CARD. The digest was derived from the PACE
     *   cipher through ICAO 9303-11 §9.7.1 — a derivation rule, where SHA-1 is
     *   correct — and on the commonest configuration in the field that rule
     *   selects SHA-1, so a qualified signing certificate's private half was
     *   signing a SHA-1 digest. The choice was made by an object identifier read
     *   out of EF.CardAccess, which is the untrusted peer. It defaults to
     *   SHA-256, and [SigningDigest] has no SHA-1 entry, so the floor is the
     *   type.
     *
     *   THAT FLOOR IS ONLY HALF OF ONE, AND THE OTHER HALF IS AT LOAD. The type
     *   fixes what a caller may ASK for; it cannot fix what the card is SENT,
     *   because that is the profile's step list. `CardProfileLoader` therefore
     *   refuses a `signChallenge` that does not hash the challenge and send
     *   exactly what it hashed.
     * @param beforeWriting an optional check, run inside the card session
     *   immediately before the first step this library cannot promise leaves the
     *   card as it found it, and allowed to abandon the operation.
     *
     *   THIS PARAMETER USED NOT TO EXIST, AND THE COMMENT IN ITS PLACE READ "NO
     *   PRE-WRITE CHECK, AND NOT BY OVERSIGHT: signing mutates nothing." That is
     *   an assertion about a step list the PROFILE writes, made by the library
     *   that runs it. Half of it is now a checked claim — a known write in this
     *   operation is refused at load — and the half that is not decidable is this
     *   parameter. A signing ceremony reaches MANAGE SECURITY ENVIRONMENT and
     *   PERFORM SECURITY OPERATION with parameters the profile chose, and this
     *   library will not say what those do.
     *
     *   It is handed the same snapshot [changePin] gets, which for a profile that
     *   reads the certificate before signing means the certificate is already in
     *   it. Omitting it costs a caller nothing and changes nothing. Supplying it
     *   for a profile whose `signChallenge` is decidably inert from end to end is
     *   [ProfileError.NoWriteStepToGuard], before the connection is taken.
     */
    public suspend fun signChallenge(
        challenge: String,
        pin: String,
        can: String?,
        keyType: CardKeyType,
        digest: SigningDigest = SigningDigest.default,
        beforeWriting: PreWriteCheck? = null,
    ): SignedChallenge {
        val context = OperationContext(
            keyType,
            mapOf(
                ContextKey.pin to RuntimeValue.Text(pin),
                ContextKey.challenge to RuntimeValue.Text(challenge),
            ),
            digest,
        )
        can?.let { context[ContextKey.can] = RuntimeValue.Text(it) }
        run(StandardOperation.signChallenge, context, beforeWriting)

        // THE GUARANTEE IS MADE HERE, SO IT IS CHECKED HERE, OUT OF WHAT RAN.
        //
        // Five reviews improved a load-time SCAN of the step list and each one was
        // evaded by something the scan could not see: an implicit `into`, a dotted
        // name that resolves against profile metadata, a second PERFORM SECURITY
        // OPERATION the profile parameterises. Those are runtime facts, so this is
        // where they are facts. The load-time refusals STAY — they fail earlier,
        // more cheaply, and without a card — and this is what they could never be:
        // evidence rather than prediction.
        //
        // IT CANNOT UN-ASK THE CARD. By the time this runs the card has already
        // done whatever the profile told it to; what this prevents is the CALLER
        // RECEIVING those octets under a promise this library cannot keep. That is
        // the correct division: the load refusal stops the ceremony from ever
        // being run, and this stops its result from ever being believed.
        val signature = context.signatureThisLibraryCanVouchFor(digest)
        return SignedChallenge(
            signature = signature,
            certificate = context.cardFileValueThisLibraryCanVouchFor(ContextKey.certificate)
                ?.bytesValue ?: ByteArray(0),
            certificateChain = context.cardFileValueThisLibraryCanVouchFor(ContextKey.certificateChain)
                ?.groupsValue.orEmpty(),
        )
    }

    /**
     * Changes the card's PIN.
     *
     * @param beforeWriting an optional check, run INSIDE the card session,
     *   immediately before the command that replaces the PIN is sent, and
     *   allowed to abandon the operation.
     *
     *   THIS IS THE ANSWER TO A REAL GAP. Both applications this library is
     *   extracted from read the certificate off the card, compared an identifier
     *   in it against the signed-in user, and refused to change the PIN when the
     *   two did not match. Without this parameter a host migrating here either
     *   loses that check or rebuilds the whole operation out of [run].
     *
     *   It is handed a snapshot of the operation context, so the certificate a
     *   profile has read by that point is
     *   `context[ContextKey.certificate]?.bytesValue`. Throwing ABANDONS THE
     *   OPERATION AND SENDS NO WRITE COMMAND — the step is never dispatched, so
     *   the card never sees it — and the error reaches the caller unchanged.
     *
     *   Supplying it for a profile whose `changePin` writes nothing is
     *   [ProfileError.NoWriteStepToGuard], raised before the connection is
     *   taken. Omitting it costs a host nothing.
     */
    public suspend fun changePin(
        oldPin: String,
        newPin: String,
        can: String? = null,
        beforeWriting: PreWriteCheck? = null,
    ) {
        val context = OperationContext(
            CardKeyType.rsa,
            mapOf(
                ContextKey.pin to RuntimeValue.Text(oldPin),
                ContextKey.newPin to RuntimeValue.Text(newPin),
            ),
        )
        can?.let { context[ContextKey.can] = RuntimeValue.Text(it) }
        run(StandardOperation.changePin, context, beforeWriting)
    }

    /**
     * Resets a blocked PIN using the PUK.
     *
     * @param newPin HAS NO DEFAULT, AND IS THE CALLER'S. The iOS predecessor
     *   wrote a fixed literal into the card here
     *   (`EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 8), so every unblocked card
     *   in the field ended up with the same PIN; the Android predecessor had no
     *   unblock at all.
     * @param beforeWriting the same seam [changePin] carries, and it is here
     *   because THIS OPERATION SHARES THE GAP AND SHARES IT MORE ACUTELY.
     *   `changePin` at least proves the caller knew the old PIN. An unblock
     *   proves nothing about whose card is against the reader — the PIN is
     *   blocked, so no PIN was presented — and it ends with a PIN of the
     *   caller's choosing stored on it. If a host has a reason to check the
     *   holder before a PIN is written, it has a stronger reason here.
     */
    public suspend fun unblockCard(puk: String, newPin: String, can: String, beforeWriting: PreWriteCheck? = null) {
        run(
            StandardOperation.unblockCard,
            OperationContext(
                CardKeyType.rsa,
                mapOf(
                    ContextKey.puk to RuntimeValue.Text(puk),
                    ContextKey.newPin to RuntimeValue.Text(newPin),
                    ContextKey.can to RuntimeValue.Text(can),
                ),
            ),
            beforeWriting,
        )
    }

    /**
     * Reads the citizen certificate and its chain.
     *
     * @param beforeWriting the same seam every other operation carries, and it is
     *   here for the same reason it is on [signChallenge]. The comment it replaces
     *   read "Reads only, and hands back what it read. Nothing to guard." — a
     *   statement about a step list the PROFILE writes. A known write here is now
     *   refused at load; what is left is the steps whose effect the profile
     *   decides, and this is how a host stops one.
     *
     *   FOR A PROFILE WHOSE `readCertificateChain` GENUINELY IS NOTHING BUT
     *   READS, SUPPLYING THIS IS [ProfileError.NoWriteStepToGuard], and that is
     *   the correct answer rather than an awkward one: the library is telling the
     *   caller, truthfully and before the card is reached, that there was nothing
     *   here to stop.
     */
    public suspend fun readCertificateChain(
        pin: String,
        can: String? = null,
        beforeWriting: PreWriteCheck? = null,
    ): CertificateChain {
        val context = OperationContext(CardKeyType.rsa, mapOf(ContextKey.pin to RuntimeValue.Text(pin)))
        can?.let { context[ContextKey.can] = RuntimeValue.Text(it) }
        run(StandardOperation.readCertificateChain, context, beforeWriting)

        // THE SAME MECHANISM, AT LOWER STAKES, AND IT COST NOTHING TO EXTEND.
        // This operation has the shape `signChallenge` had: its documentation says
        // it reads the certificate off the card, and what it returns is whatever
        // the profile left under that key — which a `pso`, a `generalAuthenticate`
        // or a host's native operation may equally have written. [ValueProvenance]
        // already knows which, so it is asked.
        val certificate = context.cardFileValueThisLibraryCanVouchFor(ContextKey.certificate)
            ?.bytesValue ?: throw ProfileError.UnresolvedVariable(ContextKey.certificate)
        return CertificateChain(
            certificate,
            context.cardFileValueThisLibraryCanVouchFor(ContextKey.certificateChain)?.groupsValue.orEmpty(),
        )
    }

    /**
     * Runs any operation the profile defines, including ones this library has
     * never heard of. The four convenience methods above are this with a name.
     *
     * ## EVERY OPERATION HAS THE SAME SHAPE, AND `establishSession` IS PART OF IT
     *
     * Connect, run the profile's `establishSession`, run the named operation,
     * read the results out of the context. The card-specific part of each is
     * entirely in the profile.
     *
     * ## BOTH OPERATIONS ARE LOOKED UP BEFORE THE CARD IS TOUCHED
     *
     * A profile that cannot do this at all — because it is the shipped empty
     * template, or because somebody deleted the operation — fails HERE, with the
     * name that is missing, rather than with a card held against the phone.
     *
     * ## THE STATUS IS REPORTED TWICE, AND NEITHER SAYS WHETHER THE CARD IS
     * WRITTEN TO
     *
     * `EstablishingSecureChannel` before PACE and `Running(operation)` after it.
     * **The library cannot know whether a profile-defined operation writes** —
     * operations are named by the profile, which the host supplies and may define
     * freely — so the operation is NAMED rather than categorised, and there is no
     * `writingCard` case on either platform.
     *
     * @throws io.github.steliyanh.eidkit.core.CardError from the card.
     * @throws io.github.steliyanh.eidkit.core.TransportError from the link, UNCHANGED.
     * @throws io.github.steliyanh.eidkit.profile.ProfileError from the profile.
     * @param beforeWriting the same seam every named convenience carries. It is
     *   offered here so that a profile-defined operation this library has never
     *   heard of gets the check on the same terms as the ones it has — otherwise
     *   the escape hatch a host reaches for would be the one place the check is
     *   unavailable, which is exactly backwards.
     *
     *   AND THIS IS ALSO WHERE THE CLAIMS THE LOADER MAKES STOP. The refusals
     *   `CardProfileLoader` applies to `signChallenge` and `readCertificateChain`
     *   bind those NAMES, because that is where this library's own conveniences
     *   make a promise. An operation of the profile's own naming carries no such
     *   promise, so it gets no such refusal — and it gets this barrier instead,
     *   which is the whole of the trade.
     */
    public suspend fun run(operationNamed: String, context: OperationContext, beforeWriting: PreWriteCheck? = null) {
        profile.operation(StandardOperation.establishSession)
        val operation = profile.operation(operationNamed)

        // AND FAIL HERE TOO IF THE CHECK COULD NEVER RUN. A caller that supplies
        // a pre-write check for an operation that writes nothing believes it is
        // guarding something. Letting the operation proceed would leave that
        // belief intact and unearned, so it is refused before the connection is
        // taken and the card is never reached. `StepInterpreter` repeats the
        // check for an interpreter driven directly; the two answer to different
        // owners and neither is redundant.
        if (beforeWriting != null && operation.steps.none { it.kind.mayMutateCard }) {
            throw ProfileError.NoWriteStepToGuard(operationNamed)
        }

        connection.withTransport { transport ->
            val session = CardSession(profile, transport)
            val interpreter = StepInterpreter(session)
            StandardNativeOperations.register(interpreter)

            connection.report(CardSessionStatus.EstablishingSecureChannel)
            // NO CHECK ON `establishSession`. It is the library's own preamble,
            // it is the same for every operation, and nothing it can read has
            // been read yet. The seam belongs to the operation the caller asked
            // for.
            interpreter.run(StandardOperation.establishSession, context)
            connection.report(CardSessionStatus.Running(operationNamed))
            interpreter.run(operationNamed, context, beforeWriting)
        }
    }
}
