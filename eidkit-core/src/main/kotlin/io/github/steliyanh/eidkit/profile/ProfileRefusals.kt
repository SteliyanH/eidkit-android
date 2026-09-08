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
     * **`establishSession` MUST CONTAIN NO STEP THIS LIBRARY CAN SEE A MUTATION
     * IN.** It is the LIBRARY'S OWN preamble. It is run before every single
     * operation, always, and it is run WITHOUT the caller's check, because at that
     * point the card has returned nothing for a check to inspect. No seam is
     * possible there — a barrier handed an empty snapshot is `NoWriteStepToGuard`
     * in a different costume — so the strictest rule available is the one taken:
     * [ProfileStepKind.mayMutateCard] is refused, a known write and equally a step
     * whose effect the PROFILE decides.
     *
     * THAT IS NOT "PROVABLY INERT", AND THIS SENTENCE USED TO SAY IT WAS. A
     * `native` step is permitted here and has to be — the preamble IS
     * `parseCardAccess` and `pace`. Host code registered under a host-chosen name
     * does what host code does, and this library neither sees inside it nor owns
     * it. The preamble is inert as far as THE COMMAND VOCABULARY THIS LIBRARY OWNS
     * can be read, with the host's own code the stated exception — which is what
     * the section below always said and what that sentence did not.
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
     * WHAT `signChallenge` HANDS BACK AS A SIGNATURE MUST BE WHAT THE CARD
     * SIGNED, OF WHAT THIS LIBRARY HASHED, OF WHAT THE CALLER SUPPLIED.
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
     * ## THE DEFECT THIS CHECK WAS REWRITTEN TO CLOSE: IT BOUND THE INSTRUMENT
     *
     * The first version asked four questions, and every one of them was about
     * the TOOLS the profile reached for rather than about the VALUE the host
     * receives. Together they established "there is a hash step, and every `pso`
     * sends its key" — which is not the claim above. Three profiles satisfied all
     * four in full, and all three LOADED against the version this replaces:
     *
     *   1. **ORDER-BLIND.** The overwrite scan began AFTER the hash step and the
     *      `pso` scan had no notion of position at all, so
     *      `readBinary into: hashedChallenge` … `pso data: $hashedChallenge
     *      into: signedChallenge` … `native hashChallenge` passed: the card
     *      signed CARD-FILE BYTES and the hash ran last, into a key nothing read
     *      again.
     *   2. **NO `pso` AT ALL.** Delete the signing command and condition four is
     *      vacuously true. `generalAuthenticate data: $pin into:
     *      signedChallenge` had the card compute over the HOLDER'S PIN and the
     *      host received the answer as its signature.
     *   3. **NO CARD OPERATION AT ALL.** `readBinary into: signedChallenge` —
     *      arbitrary bytes off a card file, returned as a signature.
     *
     * [StepInterpreter] lets `generalAuthenticate`, `pso` and `readBinary` all
     * write `into`, so the key the convenience METHOD reads back can be filled by
     * any of them. A rule that never mentions that key cannot bind it.
     *
     * ## SO THE RULE BINDS THE OUTPUT, AND IT IS ONE SENTENCE
     *
     * THE STEP THAT WRITES [ContextKey.signedChallenge] — the exact key
     * `EIDReader.signChallenge` reads its return value out of — IS A `pso`,
     * SENDING THIS LIBRARY'S OWN DIGEST OF THE CALLER'S CHALLENGE, AND IT RUNS
     * AFTER THAT DIGEST IS COMPUTED.
     *
     * Five conditions, all decidable from the profile alone:
     *
     *   1. the operation contains a `native` step naming `hashChallenge`;
     *   2. that step hashes THE CHALLENGE — its source is the challenge key, so a
     *      profile cannot redirect it at the PIN and have the card sign that;
     *   3. NO OTHER STEP ANYWHERE IN THE LIST writes the key it produced — before
     *      it as well as after it, because a write BEFORE the hash is what the
     *      signing command actually reads when the hash runs late;
     *   4. no `pso` sends anything but that key, by reference — not a literal,
     *      not another name;
     *   5. exactly the steps that write `signedChallenge` are `pso` steps that
     *      send that key and stand after the hash step, and there is at least one
     *      of them.
     *
     * FOUR AND FIVE OVERLAP ON PURPOSE. Four is about every signing command in
     * the list; five is about the one value the caller is handed. Neither implies
     * the other — four is vacuous with no `pso` present, five says nothing about
     * a `pso` whose result is discarded — and the property holds only while both
     * are true. Redundancy between a rule about instruments and a rule about
     * outcomes is not duplication; it is the second one being the one that
     * matters.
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
     * A `native` step may not write `signedChallenge` either, and that is not a
     * retreat from [CardMutation.hostDefined]. This library does not claim to
     * know what host code DOES; it does claim, in `EIDReader.signChallenge`'s own
     * documentation, that what it returns came off the card as a signature. Host
     * code that produces one is welcome to — under an operation of the host's own
     * naming, where no such sentence is written.
     *
     * @throws ProfileError.InvalidValue naming the step and the field.
     */
    fun checkSignedValueIsTheHashedChallenge(profile: CardProfile) {
        val name = StandardOperation.signChallenge
        val operation = profile.operations[name] ?: return
        val path = "operations.$name"
        val steps = operation.steps

        val hashIndex = steps.indexOfFirst {
            it.kind == ProfileStepKind.native && it.native == NativeOperationName.hashChallenge
        }
        if (hashIndex < 0) {
            throw ProfileError.InvalidValue(
                "$path.steps",
                "no '${NativeOperationName.hashChallenge}' step, so the value the card signs would not be " +
                    "one this library computed and the caller's chosen digest would mean nothing",
            )
        }
        val hashStep = steps[hashIndex]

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

        // 3. THE DIGEST HAS EXACTLY ONE PRODUCER, AND THE WHOLE LIST IS SCANNED.
        // This used to start at `hashIndex + 1`, which reads the step list as if
        // it ran in the order the check happens to walk it. A profile that wrote
        // the key FIRST and hashed LAST satisfied that scan completely and had
        // the card sign whatever the earlier step left there.
        steps.forEachIndexed { index, step ->
            if (index != hashIndex && step.into == digestKey) {
                throw ProfileError.InvalidValue(
                    "$path.steps[$index].into",
                    "'$digestKey' is what this library hashed and what the signing command must send, so " +
                        "the '${NativeOperationName.hashChallenge}' step is the only step that may write " +
                        "it — before that step as well as after it",
                )
            }
        }

        // 4. NO SIGNING COMMAND SENDS ANYTHING ELSE.
        steps.forEachIndexed { index, step ->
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

        // 5. AND THE VALUE THE CALLER IS HANDED IS BOUND TO ITS PRODUCER.
        // Conditions one to four describe the INSTRUMENTS. This one describes the
        // OUTPUT: the key `EIDReader.signChallenge` reads its return value from.
        checkTheSignatureComesFromTheSigningCommand(steps, digestKey, hashIndex, path)
    }

    /**
     * The output half of [checkSignedValueIsTheHashedChallenge], kept separate
     * because it is the half that is about the CALLER'S VALUE rather than about
     * the step list's furniture.
     *
     * `EIDReader.signChallenge` returns `context[ContextKey.signedChallenge]` and
     * nothing else. Whatever wrote that key IS the signature as far as every host
     * is concerned, so it is the thing a rule has to name.
     */
    private fun checkTheSignatureComesFromTheSigningCommand(
        steps: List<ProfileStep>,
        digestKey: String,
        hashIndex: Int,
        path: String,
    ) {
        val producers = steps.indices.filter { steps[it].into == ContextKey.signedChallenge }
        if (producers.isEmpty()) {
            throw ProfileError.InvalidValue(
                "$path.steps",
                "no step writes '${ContextKey.signedChallenge}', which is the only key this library reads " +
                    "a signature out of, so this operation hashes the challenge and then hands the caller " +
                    "nothing that came from it",
            )
        }
        for (index in producers) {
            val step = steps[index]
            if (step.kind != ProfileStepKind.pso) {
                throw ProfileError.InvalidValue(
                    "$path.steps[$index].op",
                    "'${ContextKey.signedChallenge}' is what this library hands back AS THE SIGNATURE, so " +
                        "the step that writes it must be the signing command; '${step.kind.wireValue}' " +
                        "returns something the card had to hand for another reason, and a caller would " +
                        "receive it as a signature",
                )
            }
            val data = step.data
            if (data !is ProfileValue.Reference || data.name != digestKey) {
                throw ProfileError.InvalidValue(
                    "$path.steps[$index].data",
                    "the step that writes '${ContextKey.signedChallenge}' must SEND '\$$digestKey', so " +
                        "that what comes back is a signature over the value this library hashed from the " +
                        "caller's challenge",
                )
            }
            if (index <= hashIndex) {
                throw ProfileError.InvalidValue(
                    "$path.steps[$index].op",
                    "the step that writes '${ContextKey.signedChallenge}' stands BEFORE the " +
                        "'${NativeOperationName.hashChallenge}' step, so whatever it sends is not the " +
                        "digest this library had not computed yet",
                )
            }
        }
    }
}
