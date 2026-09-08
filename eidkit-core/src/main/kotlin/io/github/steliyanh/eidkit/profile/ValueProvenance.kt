/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.protocols.SigningDigest

/**
 * WHERE A RUNTIME VALUE CAME FROM, RECORDED BY WHAT PRODUCED IT.
 *
 * ## WHY THIS EXISTS, AND WHY IT IS NOT A SIXTH RULE ABOUT STEP LISTS
 *
 * Five reviews found the same defect one layer deeper, and every fix was a
 * better SCAN of the step list:
 *
 *   1. the scan saw only `establishSession`       — the interpreter runs anything
 *   2. only `changeReferenceData` counted as a write — `mse` is the profile's
 *   3. four conditions about the INSTRUMENTS      — the output was unbound
 *   4. `pso` steps at any position                — the ordering was free
 *   5. the DECLARED `step.into`                   — the EFFECTIVE key differs
 *
 * Each fix was correct. Each was a PREDICTION about what the interpreter would
 * do, made by reading the profile, and the interpreter has runtime semantics a
 * scan cannot fully see:
 *
 *  * `step.into ?: ContextKey.hashedChallenge` — the key a step writes is not
 *    always the key a step DECLARES, and a scan comparing declared keys reads
 *    null where the run reads `hashedChallenge`;
 *  * [StepInterpreter]'s dotted-name resolution consults PROFILE METADATA before
 *    the operation context, so two references a scan sees as the same string are
 *    two different values at run time;
 *  * `pso` P1/P2 come from the profile, so PERFORM SECURITY OPERATION does not
 *    mean "compute a signature" and this library must not pretend it does.
 *
 * So the property is established WHERE IT IS A FACT: at the moment
 * `EIDReader.signChallenge` is about to return, out of what actually ran.
 *
 * ## IT IS THE MECHANISM THE TRANSCRIPT ALREADY USES, NOT A SECOND ONE
 *
 * `RecordingWrapper` used to decide what a command CONTAINED from what a command
 * WAS — an instruction denylist — and it now redacts by PROVENANCE: the layer
 * that KNOWS a value is a credential says so, before any step runs, and the
 * recorder blanks anything carrying it. This is the same idea applied to the
 * other direction of travel. The layer that KNOWS where a value came from — the
 * interpreter branch that read the file, sent the command or resolved the
 * reference — says so, and the boundary that makes a promise reads it back.
 *
 * ## THE TAG CANNOT BE FORGED FROM A PROFILE, AND HERE IS WHY, IN FOUR PARTS
 *
 * 1. **IT IS NOT IN THE VALUE.** A profile can cause a context entry to hold
 *    particular octets; [RuntimeValue] carries no provenance, so no octets a
 *    profile can arrange for carry a tag. The tag lives in a PARALLEL map on
 *    [OperationContext], keyed by the same name, written only by this module.
 * 2. **THERE IS NO PROFILE FIELD THAT NAMES ONE.** The vocabulary below is
 *    closed, and no [ProfileStep] field, no schema property and no JSON value
 *    spells any subclass of it. A profile chooses WHICH branch of the interpreter
 *    runs; it never chooses what that branch records.
 * 3. **EVERY BRANCH RECORDS WHAT IT ACTUALLY DID.** `readBinary` records that it
 *    read a card file; `pso` records the command kind AND the provenance of the
 *    octets it actually sent; `hashChallenge` records the provenance of the value
 *    it actually hashed and the digest it actually used. A dotted reference that
 *    resolves against profile metadata is recorded as profile metadata even when
 *    a context entry of the same spelling exists, because the recording is made
 *    by the resolver from the branch it took.
 * 4. **HOST CODE CANNOT NAME A STAMP.** [OperationContext]'s public `set` is the
 *    only write a consumer can name, and it stamps [HostOperation] while a
 *    `native` step is running and [CallerSupplied] otherwise. A host may produce
 *    any value it likes; there is no spelling available to it that says the
 *    value came off a card. **Read part 4 together with the section below: on
 *    this platform it is a statement about what SOURCE CAN EXPRESS, and not
 *    about isolation.**
 *
 * ## WHAT PART 4 IS WORTH ON THE JVM, WHICH IS LESS THAN IT READS LIKE
 *
 * THIS SECTION EXISTS BECAUSE PART 4 USED TO BE STATED AS A FACT AND WAS A
 * CONVENTION. It said host code CANNOT REACH the stamp, resting on `record`,
 * `snapshot` and `currentStepAttribution` being `internal`. On the twin,
 * `internal` makes the forging sequence inexpressible and that sentence is
 * simply true. **KOTLIN `internal` IS NOT A BOUNDARY ON THE JVM.** It compiles
 * to a PUBLIC method with a mangled name, and `javap` on the built class showed
 *
 * ```
 * public final void record$eidkit_android_eidkit_core(String, RuntimeValue, ValueProvenance)
 * public final void setCurrentStepAttribution$eidkit_android_eidkit_core(ValueProvenance)
 * ```
 *
 * A Java-source host — or any non-Kotlin JVM code in the same process — could
 * call those directly, with no reflection, and place the exact
 * [CardResponse] of a [LibrarysDigest] that `signatureThisLibraryCanVouchFor`
 * demands, plus the ledger entry it counts. That was verified by compiling such
 * a caller, not argued from the source.
 *
 * Those members now carry `@JvmSynthetic`, and **that closes exactly one thing
 * and it is worth naming precisely:**
 *
 *  * **IT CLOSES JAVA SOURCE.** `javac` refuses to reference a synthetic member,
 *    so the sequence above no longer compiles. That is the property the twin's
 *    `internal` already gave, now given here too, and `ProfileVisibilityTest`
 *    asserts it against the CLASS FILE rather than against the keyword.
 *  * **IT DOES NOT STOP REFLECTION.** `getDeclaredMethod` finds a synthetic
 *    method and `setAccessible(true)` calls it. Nothing in a JVM library can
 *    prevent that.
 *  * **IT DOES NOT STOP HAND-WRITTEN BYTECODE.** `ACC_SYNTHETIC` is advice to
 *    compilers. A classfile that names the method verifies and runs.
 *  * **IT IS NOT A SANDBOX.** Code in this process can also rewrite the fields
 *    directly, replace the class, or attach an agent. A library does not defend
 *    against the process it is loaded into and this one does not pretend to.
 *
 * **WHO IS DECEIVED IF SOMEBODY DOES IT ANYWAY, WHICH IS THE POINT.** In-process
 * forgery is the HOST forging a stamp for ITSELF. The party it can mislead is
 * the host's own downstream caller — the server the certificate and signature
 * are forwarded to — and that party was never relying on this stamp; it relies
 * on the card's signature, which this library does not hold the key to and
 * cannot make. What the mechanism defends against is a HOSTILE OR CARELESS
 * PROFILE, which is untrusted data the host ships and reviews, and against which
 * parts 1 to 3 hold with no help from visibility at all. Part 4 keeps honest
 * host code from accidentally claiming a card origin. It is not, and was never,
 * a defence against host code that has decided to lie.
 *
 * **WHERE THE ANNOTATION IS AND IS NOT APPLIED.** On the members this argument
 * names, and not module-wide. Every `internal` member of this module has the
 * same JVM visibility, and annotating all of them would buy nothing except where
 * a written guarantee rests on invisibility — which is here. A blanket
 * application would also read as a security boundary, and the four bullets above
 * are why it is not one.
 *
 * ## WHAT IT DOES NOT ESTABLISH, SAID BEFORE ANYBODY ASKS
 *
 * IT IS NOT A CLAIM THAT A SIGNATURE IS CRYPTOGRAPHICALLY VALID. This library
 * does not hold the public half of the card's signing key and does not verify.
 * What it establishes is the chain of custody of the octets: they are the card's
 * answer to a PERFORM SECURITY OPERATION that this library sent, whose data field
 * was this library's own digest, taken with the algorithm the caller chose, of
 * the challenge the caller supplied.
 *
 * IT IS NOT A READING OF P1/P2. Their meaning is the card's specification and
 * this library refuses to hold card knowledge. See
 * [OperationContext.signatureThisLibraryCanVouchFor] for the one thing that CAN
 * be said about a step list with two of them, and for why it is said.
 *
 * THREAD SAFETY: publishable. Every subclass is immutable and holds only
 * strings, enums and other provenances.
 */
public sealed class ValueProvenance {

    /**
     * Placed in the context by the CALLER, under this name, before any step ran.
     * `EIDReader`'s conveniences seed the challenge, the PIN, the PUK, the
     * replacement PIN and the card access number this way, and a host driving
     * `run(operationNamed, context)` seeds whatever it likes.
     */
    public data class CallerSupplied(public val name: String) : ValueProvenance()

    /** Read out of a file the profile named, by a `readBinary` step. */
    public data object CardFileContents : ValueProvenance()

    /**
     * Read out of the PROFILE ITSELF — `keys.<name>.<member>` or
     * `credentials.<name>.<member>`.
     *
     * THIS SUBCLASS IS THE ONE THAT CLOSES A DOTTED-NAME ALIAS. Resolution
     * consults profile metadata BEFORE the operation context, so a step naming
     * `keys.signing.ref` receives a key reference byte even when a context entry
     * of exactly that spelling exists and holds something else. A rule that
     * compares the two SPELLINGS sees a match; the resolver knows which branch it
     * took, so it is the resolver that records.
     */
    public data class ProfileMetadata(public val name: String) : ValueProvenance()

    /**
     * This library's own digest, taken with the algorithm the caller chose, of
     * the value beneath. Produced by the `hashChallenge` native operation and by
     * nothing else.
     *
     * THE SOURCE IS CARRIED RATHER THAN ASSUMED. A `hashChallenge` step names
     * what it hashes in its `credential` field, so a second one that hashes the
     * PIN produces a digest of the PIN — and says so here, whatever key it wrote
     * it under and whether or not it declared that key.
     */
    public data class LibrarysDigest(public val of: ValueProvenance, public val using: SigningDigest) :
        ValueProvenance()

    /**
     * What the card returned when this library sent it the value beneath, by a
     * step of the kind named.
     *
     * The kind is carried because `pso` and `generalAuthenticate` both write
     * `into`, and a caller told it is receiving a signature must not receive an
     * authentication answer instead.
     */
    public data class CardResponse(public val to: ValueProvenance, public val sentBy: ProfileStepKind) :
        ValueProvenance()

    /**
     * Produced by host code registered under this name, during a `native` step.
     *
     * [CardMutation.hostDefined] says this library does not claim to know what
     * host code DOES. This subclass is the other half of the same boundary: it
     * does not claim to know, and it also does not let the result be mistaken for
     * something the card produced. A host operation that computes a signature is
     * welcome to — under an operation of the host's own naming, run through
     * `EIDReader.run`, where this library makes no promise about what comes back.
     */
    public data class HostOperation(public val name: String) : ValueProvenance()

    /**
     * Written by something that did not say where it came from.
     *
     * It exists so that "nothing said" is a VALUE rather than an absence that
     * reads as agreement. Nothing in this module produces it; a context built by a
     * host and handed straight to a boundary check would carry it.
     */
    public data object Unattributed : ValueProvenance()

    /**
     * A short description for an error message, carrying no octets.
     *
     * It names SHAPES — "a card file", "the card's answer" — and never a value, a
     * file identifier or a command parameter, because this string reaches a
     * host's logs. Byte-identical to the twin's `summary`, so the same profile
     * produces the same diagnosis on both platforms.
     */
    public val summary: String
        get() = when (this) {
            is CallerSupplied -> "supplied by the caller as '$name'"
            is CardFileContents -> "read out of a card file"
            is ProfileMetadata -> "read out of the profile as '$name'"
            is LibrarysDigest -> "this library's ${using.name} digest of (${of.summary})"
            is CardResponse -> "the card's answer to a '${sentBy.wireValue}' carrying (${to.summary})"
            is HostOperation -> "produced by the host's native operation '$name'"
            is Unattributed -> "of unrecorded origin"
        }
}

/**
 * THE SIGNATURE `EIDReader.signChallenge` IS ABOUT TO HAND BACK, OR AN ERROR.
 *
 * ## THE PROPERTY, IN ONE SENTENCE
 *
 * The octets under [ContextKey.signedChallenge] are the card's answer to a
 * PERFORM SECURITY OPERATION whose data field was this library's own digest,
 * taken with [digest], of the challenge the caller supplied — and exactly ONE
 * such answer was kept during the whole operation.
 *
 * ## WHY THE LAST CLAUSE IS THERE
 *
 * `pso` DOES NOT MEAN "COMPUTE A SIGNATURE". Its P1 and P2 come from the profile,
 * the security environment it runs under was set by an `mse` whose parameters
 * also come from the profile, and this library holds no card specification with
 * which to read either. So a step list may contain two PERFORM SECURITY
 * OPERATIONs, both sent this library's digest, both satisfying every load-time
 * condition, of which the one whose answer is handed back is not the one that
 * signed.
 *
 * **What this library cannot do is decide which of two answers is the signature.
 * What it can do is refuse to guess.** If two card answers to the digest were
 * kept, the operation is ambiguous about which one the caller is receiving, and
 * an ambiguous answer is not a guarantee. One is required.
 *
 * A `pso` whose answer is DISCARDED — no `into` — is not counted, and that is
 * deliberate rather than an oversight: a ceremony that sends the digest to the
 * card twice and keeps one answer is unambiguous, and an answer nothing kept
 * cannot be the value returned.
 *
 * ## WHAT IS STILL NOT ESTABLISHED
 *
 * With exactly one such answer, this library still cannot say that the card's P1
 * and P2 named a signing operation rather than some other one. That is card
 * knowledge, it is the profile author's, and the honest floor is the chain of
 * custody rather than a pretence of semantics. A card whose signing ceremony this
 * shape cannot express writes an operation of its own name and runs it through
 * `EIDReader.run`, where no promise is made.
 *
 * @param digest the algorithm the caller asked for. It is compared, so a step
 *   list that hashed with something else is refused even though it hashed the
 *   right thing.
 * @throws ProfileError.UnresolvedVariable when nothing wrote the key at all.
 * @throws ProfileError.UnprovenReturnValue when something did and it was not this.
 */
internal fun OperationContext.signatureThisLibraryCanVouchFor(digest: SigningDigest): ByteArray {
    val key = ContextKey.signedChallenge
    val signature = this[key]?.bytesValue ?: throw ProfileError.UnresolvedVariable(key)
    val required = ValueProvenance.CardResponse(
        to = ValueProvenance.LibrarysDigest(
            of = ValueProvenance.CallerSupplied(ContextKey.challenge),
            using = digest,
        ),
        sentBy = ProfileStepKind.pso,
    )
    val found = provenanceOf(key)
    if (found != required) {
        throw ProfileError.UnprovenReturnValue(
            key,
            "the card's answer to a '${ProfileStepKind.pso.wireValue}' carrying this library's " +
                "${digest.name} digest of the caller's challenge",
            found.summary,
        )
    }
    val kept = keptCardAnswers.count { it == required }
    if (kept != 1) {
        throw ProfileError.UnprovenReturnValue(
            key,
            "exactly one kept card answer to that digest, so that which answer is the signature is " +
                "not a guess",
            "$kept of them",
        )
    }
    return signature
}

/**
 * A VALUE THIS LIBRARY SAYS IT READ OFF THE CARD, OR AN ERROR.
 *
 * ## THE SAME MECHANISM, AT LOWER STAKES, AND IT COMES FOR FREE
 *
 * `readCertificateChain` has the unbound-output shape `signChallenge` had: its
 * documentation says it "reads the citizen certificate and its chain", and what
 * it actually returns is whatever the profile left under [ContextKey.certificate]
 * and [ContextKey.certificateChain]. Those keys can be written by a `pso`, by a
 * `generalAuthenticate` or by host code, so a host could be handed a card's
 * answer to some command, or bytes a native operation invented, and told it was
 * the certificate on the card.
 *
 * The stakes are lower — a host parses a certificate and will find a
 * non-certificate unusable, where a signature is opaque and gets forwarded — but
 * the shape is identical and the mechanism already exists, so the same rule is
 * applied rather than an exception written.
 *
 * **A MISSING VALUE IS NOT A FAILURE HERE.** `signChallenge` returns the
 * certificate and the chain ALONGSIDE the signature and a profile need not read
 * either, so absence returns null and only a value with the wrong origin throws.
 * The caller decides whether absence matters; `readCertificateChain` decides that
 * it does and says so itself.
 *
 * ## WHAT THE STAMP CLAIMS, AND WHAT IT LEAVES TO THE HOST
 *
 * **[ValueProvenance.CardFileContents] says the octets CAME OFF A CARD FILE. It
 * does not say they came off a PARTICULAR one.** The profile chooses which
 * `files` entry each read selects, so a profile that reads a different file into
 * [ContextKey.certificate] produces a value whose stamp is TRUTHFUL, and this
 * returns it normally. The check cannot see that substitution: the thing
 * substituted is the profile's own choice, and the profile is this library's
 * INPUT rather than the adversary the check was built against.
 *
 * What it does still promise is not nothing. The octets were NOT INVENTED:
 * anything the host handed in, anything a step computed and anything a native
 * operation produced carries a different stamp and is refused right here. So the
 * value came off the card that was in front of the reader, and the only question
 * left open is WHICH FILE on it.
 *
 * **BINDING A CERTIFICATE TO AN EXPECTED IDENTITY — validating the chain to a
 * trusted issuer, matching the subject to the signed-in user, checking
 * revocation — IS THE HOST'S SERVER'S DUTY. This library does not do it and does
 * not claim to.** Only that server knows who was expected.
 *
 * It stops here rather than naming the file, and that is a decision and not an
 * oversight. A stamp could carry the profile's NAME for the file it read, but
 * that name is chosen by the same profile that chose the read, so it would catch
 * a careless profile and never a hostile one. Carrying the file's REAL identifier
 * would mean this library holding card identifiers, which it refuses on principle
 * and which the constants gate forbids by shape. Stated for profile authors in
 * `docs/CARD-PROFILE.md`, "What a card-file stamp claims, and what your server
 * still owes".
 *
 * @throws ProfileError.UnprovenReturnValue when the value did not come off a card.
 */
internal fun OperationContext.cardFileValueThisLibraryCanVouchFor(key: String): RuntimeValue? {
    val value = this[key] ?: return null
    val found = provenanceOf(key)
    if (found != ValueProvenance.CardFileContents) {
        throw ProfileError.UnprovenReturnValue(key, "octets read out of a card file", found.summary)
    }
    return value
}
