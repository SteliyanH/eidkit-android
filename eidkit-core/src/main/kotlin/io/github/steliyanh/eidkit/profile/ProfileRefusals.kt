/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.NativeOperationName
import io.github.steliyanh.eidkit.operations.StandardOperation

/**
 * THE LOAD-TIME REFUSALS THAT ARE ABOUT WHAT AN OPERATION DOES.
 *
 * [CardProfileLoader] refuses a profile that is malformed: a missing field, a
 * wrong type, a name nothing defines, a parent chain that does not terminate.
 * The refusals here are a different kind. They are not about the SHAPE of the
 * profile — every profile they reject parses perfectly — but about what this
 * library would go on to CLAIM about a step list the profile wrote.
 *
 * ## THE ONE IDEA, STATED ONCE, BECAUSE IT IS THE WHOLE OF THIS FILE
 *
 * This library kept asserting what a profile-defined operation DOES, when the
 * profile is the thing that defines it. `CardSessionStatus` already refuses to
 * categorise an operation as reading or writing, in those words, because
 * "operations are named by the PROFILE, which the host supplies and may define
 * freely". That reasoning was accepted for a progress message, and then the same
 * library assumed "signing mutates nothing" in order to decide whether to guard
 * an actual write.
 *
 * So: WHERE THIS LIBRARY NAMES AN OPERATION NON-MUTATING, THAT IS A CHECKED
 * CLAIM, made here, before a card is reached. WHERE IT CANNOT KNOW, IT DOES NOT
 * ASSERT — it hands the host a `beforeWriting` seam instead.
 *
 * INTERNAL. These are the loader's, and a host that wanted to run them itself
 * would be asking whether a profile it already loaded is acceptable, which the
 * load already answered. Mirrors the twin, where they are `internal` members of
 * an extension on the loader for the same reason.
 */
internal object ProfileRefusals {

    /**
     * THE OPERATIONS THIS LIBRARY RUNS WITHOUT A SEAM MUST EARN WHAT IT SAYS
     * ABOUT THEM.
     *
     * ## WHY LOAD AND NOT RUN
     *
     * A load-time refusal is decidable from the profile alone, is testable with
     * no card present, cannot be forgotten at a call site, and reports the actual
     * fault rather than a symptom. A run-time guard on the same property would
     * have to be repeated at every call site that ever grows, and the defect
     * below is precisely what happens when one of them is missed.
     *
     * ## THE TWO TIERS, AND WHY THEY DIFFER
     *
     * **`establishSession` must contain nothing this library cannot vouch for.**
     * It is the LIBRARY'S OWN preamble. It is run before every single operation,
     * always, and it is run WITHOUT the caller's check, because at that point the
     * card has returned nothing for a check to inspect. No seam is possible
     * there — a barrier handed an empty snapshot is `NoWriteStepToGuard` in a
     * different costume — so the only honest position is that the preamble must
     * be provably inert. [ProfileStepKind.mayMutateCard] is refused: a known
     * write, and equally a step whose effect the PROFILE decides.
     *
     * **`signChallenge` and `readCertificateChain` must contain no KNOWN write.**
     * These are operations the CALLER asked for by name, and this library runs
     * both with `beforeWriting = null` and used to say, in a comment, "signing
     * mutates nothing" and "Reads only, and hands back what it read. Nothing to
     * guard." A profile that put a `changeReferenceData` step into
     * `signChallenge` therefore replaced the card's PIN with no seam any host
     * could reach. That comment is now this check. The narrower predicate is
     * deliberate: signing genuinely needs `mse` and `pso`, whose effects the
     * profile decides, and refusing those would refuse every real signing
     * profile. For those the library stops asserting and gives the seam — both
     * conveniences now take `beforeWriting`, and it fires before the first step
     * the library cannot vouch for.
     *
     * ## WHAT IS NOT COVERED, SAID PLAINLY
     *
     * [ProfileStepKind.native] steps. A native operation is code the HOST
     * registered under a name the HOST wrote into its own profile; this library
     * cannot see inside it and does not own it. That is
     * [CardMutation.hostDefined] and it is a boundary of ownership, not an
     * oversight.
     *
     * @throws ProfileError.InvalidValue naming the operation and the step index.
     */
    fun checkUnguardedOperations(profile: CardProfile) {
        refuse(
            profile,
            StandardOperation.establishSession,
            { it.kind.mayMutateCard },
            "session establishment runs before every operation and before any pre-write check can see " +
                "what the card returned",
        )
        for (name in StandardOperation.libraryVouchesNothingIsWritten) {
            refuse(
                profile,
                name,
                { it.kind.writesToCard },
                "this library runs '$name' without a pre-write check of its own and states that it does " +
                    "not write, so a write in it would reach the card with no seam a host could reach",
            )
        }
    }

    /** Refuses the first step of [name] that matches, naming its index. */
    private fun refuse(profile: CardProfile, name: String, matches: (ProfileStep) -> Boolean, reason: String) {
        val operation = profile.operations[name] ?: return
        operation.steps.forEachIndexed { index, step ->
            if (matches(step)) {
                throw ProfileError.InvalidValue(
                    "operations.$name.steps[$index].op",
                    "this library cannot promise '${step.kind.wireValue}' leaves the card as it found it " +
                        "(${step.kind.mutation.name}), and $reason",
                )
            }
        }
    }

    /**
     * WHAT `signChallenge` SENDS TO BE SIGNED MUST BE WHAT THIS LIBRARY HASHED.
     *
     * ## THE FLOOR `SigningDigest` PUTS IN THE TYPE, ENFORCED AT THE BOUNDARY
     *
     * `SigningDigest` has no SHA-1 entry, so a caller cannot ASK for SHA-1. That
     * is a real floor and it is not the whole floor. `EIDReader.signChallenge`
     * puts the caller's chosen digest in the operation context and then runs
     * profile-defined steps, and the interpreter forwards whatever a step names.
     * A profile could therefore omit the `hashChallenge` step entirely, overwrite
     * the key it produced with something else, or put another name straight into
     * the signing command — and the card would sign a value this library never
     * computed, while `SigningDigest` reported a clean SHA-256. The type floor
     * cannot see any of that, because it is a fact about the PROFILE and not
     * about the parameter.
     *
     * So the claim is checked where the claim is made: in the operation this
     * library NAMES `signChallenge` and documents as signing the caller's
     * challenge under the caller's digest. Four conditions, all decidable from
     * the profile alone:
     *
     *   1. the operation contains a `native` step naming `hashChallenge`;
     *   2. that step hashes THE CHALLENGE — its source is the challenge key, so a
     *      profile cannot redirect it at the PIN and have the card sign that;
     *   3. nothing later in the operation overwrites the key it wrote into;
     *   4. every `pso` step in the operation sends exactly that key, by
     *      reference — not a literal, not another name.
     *
     * ## WHAT THIS DELIBERATELY REFUSES TO COVER
     *
     * Only the operation named `signChallenge`. A card whose signing ceremony
     * genuinely needs a different shape writes an operation of its own and runs
     * it through `EIDReader.run`, where this library makes NO claim about what is
     * signed and the host owns the question. The floor exists because the
     * convenience METHOD makes a promise; it does not follow the profile
     * everywhere.
     *
     * @throws ProfileError.InvalidValue naming the step and the field.
     */
    fun checkSignedValueIsTheHashedChallenge(profile: CardProfile) {
        val name = StandardOperation.signChallenge
        val operation = profile.operations[name] ?: return
        val path = "operations.$name"

        val hashIndex = operation.steps.indexOfFirst {
            it.kind == ProfileStepKind.native && it.native == NativeOperationName.hashChallenge
        }
        if (hashIndex < 0) {
            throw ProfileError.InvalidValue(
                "$path.steps",
                "no '${NativeOperationName.hashChallenge}' step, so the value the card signs would not be " +
                    "one this library computed and the caller's chosen digest would mean nothing",
            )
        }
        val hashStep = operation.steps[hashIndex]

        // The source key is the step's `credential` field when present, which is
        // how a profile names what to hash. It may only ever be the challenge.
        val source = hashStep.credential
        if (source != null && source != ContextKey.challenge) {
            throw ProfileError.InvalidValue(
                "$path.steps[$hashIndex].credential",
                "'${NativeOperationName.hashChallenge}' in this operation may only hash " +
                    "'${ContextKey.challenge}'; hashing '$source' would have the card sign something the " +
                    "caller did not supply as a challenge",
            )
        }

        val digestKey = hashStep.into ?: ContextKey.hashedChallenge
        for (index in hashIndex + 1 until operation.steps.size) {
            if (operation.steps[index].into == digestKey) {
                throw ProfileError.InvalidValue(
                    "$path.steps[$index].into",
                    "'$digestKey' is what this library hashed and what the signing command must send; a " +
                        "later step may not overwrite it",
                )
            }
        }

        operation.steps.forEachIndexed { index, step ->
            if (step.kind == ProfileStepKind.pso) {
                val data = step.data
                if (data !is ProfileValue.Reference || data.name != digestKey) {
                    throw ProfileError.InvalidValue(
                        "$path.steps[$index].data",
                        "the signing command must send '\$$digestKey', which is what this library hashed " +
                            "with the digest the caller chose, and nothing else",
                    )
                }
            }
        }
    }
}
