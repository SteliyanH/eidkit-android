/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.operations

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.profile.NativeOperation
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.profile.ValueProvenance
import io.github.steliyanh.eidkit.protocols.CardAccess
import io.github.steliyanh.eidkit.protocols.PACEHandler

/**
 * The native operations this library registers by default.
 *
 * THIS IS THE HARD LINE BETWEEN DATA AND CODE. A profile step may NAME a
 * computation; it may not DESCRIBE one. `parseCardAccess`, `pace` and
 * `hashChallenge` are cryptography, so they are code registered by name — the
 * shape Open eCard's CardInfo uses, and the shape every project that tried a
 * fully general smart card DSL ended up wishing it had used.
 *
 * A host may register its own under its own names, and may replace these.
 *
 * ## THE THREE ARE WIRING, AND THEY INVENT NOTHING
 *
 * Everything PACE needs — the mapping, the key agreement, the cipher, the
 * digest, the key length, the domain parameters — is read out of EF.CardAccess
 * at run time, from the card. The profile neither supplies nor overrides any of
 * it. What the profile contributes is exactly two things: THAT a step runs, and
 * WHICH CREDENTIAL it runs with.
 */
public object StandardNativeOperations {

    /** Registers all three. Registering twice under one name replaces. */
    public fun register(interpreter: StepInterpreter) {
        interpreter.register(NativeOperationName.parseCardAccess, parseCardAccess)
        interpreter.register(NativeOperationName.pace, performPACE)
        interpreter.register(NativeOperationName.hashChallenge, hashChallenge)
    }

    /**
     * Parses EF.CardAccess and prepares the PACE engine from it.
     *
     * The octets come from wherever the step's `into` names, defaulting to the
     * context key a `readBinary` over the card access file writes.
     */
    private val parseCardAccess = NativeOperation { session, step, context ->
        val key = step.into ?: ContextKey.cardAccess
        val bytes = context[key]?.bytesValue ?: throw ProfileError.UnresolvedVariable(key)
        val cardAccess = CardAccess.parse(bytes)
        session.paceHandler = PACEHandler(cardAccess, session)
        Log.profile.debug { "EF.CardAccess parsed: ${cardAccess.securityInfos.size} security info(s)" }
    }

    /**
     * Runs PACE with the credential the step names.
     *
     * The password REFERENCE comes from the profile's credential entry; the
     * password VALUE comes from the operation context under the credential's own
     * name. There is no second naming scheme to get wrong.
     *
     * ## RUNNING IT TWICE IN ONE SESSION IS HOW CARD-ACCESS-NUMBER CHAINING WORKS
     *
     * The second run's commands travel inside the first run's secure messaging,
     * and its keys replace them on success. That is settled here, once, rather
     * than in three view models and one `startReading`
     * (`EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 1).
     *
     * ## A CREDENTIAL THE CALLER DID NOT SUPPLY IS NOT AN ERROR
     *
     * A profile may offer an optional card-access-number step, and a caller with
     * no number to give skips it. The step is SKIPPED and the credential is NOT
     * marked established — so an operation that requires it is still refused
     * before it touches the card, which is the property that makes skipping safe.
     */
    private val performPACE = NativeOperation { session, step, context ->
        val credentialName = step.credential ?: throw ProfileError.MissingRequiredField("step.credential")
        val handler = session.paceHandler ?: throw CardError.PACENotSupported
        val credential = session.profile.credential(credentialName)
        val password = context[credentialName]?.textValue
        if (password == null) {
            Log.profile.debug { "pace step for '$credentialName' skipped — no value supplied" }
        } else {
            val expected = credential.length
            if (expected != null && password.length != expected) {
                throw ProfileError.InvalidValue("credentials.$credentialName", "expected $expected characters")
            }
            // NEVER LOGGED, IN ANY FORM. The octets are handed straight down and
            // `doPACE` copies them; nothing here keeps a reference to either.
            handler.doPACE(password.toByteArray(Charsets.UTF_8), credential.keyReference)
            session.markCredentialEstablished(credentialName)
        }
    }

    /**
     * Hashes the challenge with the digest THE CALLER CHOSE.
     *
     * `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 4: the rule had two homes
     * across the two platforms, in `CardService.sign()` on one and
     * `PACEHandler.getHashedChallenge()` on the other. This is its only home
     * here.
     *
     * IT USED TO BE THE DIGEST THE NEGOTIATED PACE CIPHER IMPLIED, which is a
     * key-derivation rule and selects SHA-1 on the commonest configuration — for
     * a value a qualified signing key then signs, chosen by an object identifier
     * the card supplied. It now comes from [OperationContext.signingDigest],
     * which defaults to SHA-256 and cannot name SHA-1 at all. See
     * [io.github.steliyanh.eidkit.protocols.SigningDigest].
     */
    private val hashChallenge = NativeOperation { session, step, context ->
        val handler = session.paceHandler ?: throw CardError.PACENotSupported
        val source = step.credential ?: ContextKey.challenge
        val challenge = context[source]?.textValue ?: throw ProfileError.UnresolvedVariable(source)
        val hashed = handler.hashChallenge(challenge.toByteArray(Charsets.UTF_8), context.signingDigest)
        // AND IT RECORDS WHAT IT HASHED, UNDER THE KEY IT ACTUALLY WROTE.
        //
        // Both `step.credential ?: ContextKey.challenge` and
        // `step.into ?: ContextKey.hashedChallenge` are resolved HERE and nowhere
        // else, and a load-time scan reading the profile sees null for either.
        // That is the fifth finding in its most direct form: a SECOND
        // `hashChallenge` step with no `into` writes `hashedChallenge`
        // implicitly, so a scan comparing declared `into` fields — null against
        // "hashedChallenge" — finds no second producer of the digest and passes.
        // With `credential: "pin"` that second step replaces the digest of the
        // challenge with a digest of the HOLDER'S PIN, the signing command sends
        // it, and the card signs the PIN: an offline PIN-guessing oracle handed
        // back through `SignedChallenge.signature`.
        //
        // The record made here is of the EFFECTIVE source and lands under the
        // EFFECTIVE key, because this is the line where both are decided. The
        // digest ALGORITHM is recorded too, so a value hashed with something other
        // than what the caller asked for is refused even though it is a digest of
        // the right thing.
        context.record(
            step.into ?: ContextKey.hashedChallenge,
            RuntimeValue.Bytes(hashed),
            ValueProvenance.LibrarysDigest(context.provenanceOf(source), context.signingDigest),
        )
    }
}
