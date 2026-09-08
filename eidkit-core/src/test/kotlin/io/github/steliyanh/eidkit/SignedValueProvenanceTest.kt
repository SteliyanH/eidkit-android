/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.NativeOperationName
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.ProfileError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * WHAT `signChallenge` HANDS BACK, AND WHERE IT CAME FROM.
 *
 * [HostileProfileTest] attacks what an operation DOES. This suite attacks the
 * other half of the same promise: what the caller RECEIVES. The distinction is
 * not academic. The first version of the signing floor asked four questions — is
 * there a hash step, does it hash the challenge, is its result overwritten later,
 * does every `pso` send it — and every one of them was about the INSTRUMENTS a
 * profile reached for. None named [ContextKey.signedChallenge], which is the key
 * `EIDReader.signChallenge` reads its return value out of, and three profiles
 * therefore satisfied all four in full while handing the host something that was
 * not a signature over its challenge. All three loaded. All three are here.
 *
 * AND THE SUITE THEY WERE MISSING FROM HAD NOT ONE ORDERING ASSERTION IN IT. It
 * tested the four conditions as written rather than the property they exist to
 * establish, so a rule with no notion of position passed it completely. The last
 * two tests here are the property itself: every ordering of the fixture's own
 * signing steps, and a model of the interpreter's dataflow that says, in the
 * words the refusal's header uses, what the card must have signed.
 *
 * EVERY REFUSAL TEST HERE FAILED AGAINST THE TREE THAT PRECEDED IT: the profile
 * loaded and there was no error to catch. Mirrors the iOS twin's
 * `SignedValueProvenanceTests`, test for test.
 */
class SignedValueProvenanceTest {

    // ── 1. The three executed evasions ───────────────────────────────────

    /**
     * **EVASION ONE — ORDER-BLIND.** The card signs card-file bytes, and the hash
     * runs last into a key nothing reads again.
     *
     * ## THE ATTACK
     *
     * `readBinary into: hashedChallenge` FIRST, then `pso data:
     * $hashedChallenge into: signedChallenge`, and `native hashChallenge` LAST.
     * The overwrite scan began after the hash step, so a write BEFORE it was
     * outside the scan entirely — and the `pso` scan had no notion of position at
     * all. Both were satisfied, and the value the card put its signing key over
     * was whatever the first step had read off a card file.
     *
     * ## WHAT THE OLD TREE DID INSTEAD
     *
     * It loaded, and it signed.
     */
    @Test
    fun hashingAfterTheSigningCommandIsRefusedAtLoad() {
        val steps = Fixtures.signingSteps()
        val hash = steps.filter { Fixtures.field(it, "native") == NativeOperationName.hashChallenge }
        val rest = steps.filter { Fixtures.field(it, "native") != NativeOperationName.hashChallenge }
        // A read of a file the fixture already declares, into the key the digest
        // lives in. No card value is written in this file either.
        val hostile = Fixtures.withSigningSteps(listOf(READ_INTO_THE_DIGEST_KEY) + rest + hash)
        assertEquals(
            "operations.${StandardOperation.signChallenge}.steps[0].into",
            Fixtures.refusedPath(hostile),
        )
    }

    /**
     * AND THE ORDERING IS REFUSED EVEN WITH NOTHING TO OVERWRITE, which is the
     * condition stated on its own rather than as a side effect of another one.
     *
     * The `pso` is moved to the front and nothing else writes the digest key.
     * Condition three has nothing to say about this list — the hash step is the
     * only step that writes `hashedChallenge` — and condition four is content,
     * because the `pso` does send `$hashedChallenge`. It sends it before it
     * exists.
     */
    @Test
    fun aSigningCommandBeforeTheHashStepIsRefusedAtLoad() {
        val steps = Fixtures.signingSteps()
        val signing = steps.filter { Fixtures.field(it, "op") == "pso" }
        val rest = steps.filter { Fixtures.field(it, "op") != "pso" }
        val path = Fixtures.refusedPath(Fixtures.withSigningSteps(signing + rest))
        assertEquals("operations.${StandardOperation.signChallenge}.steps[0].op", path)
    }

    /**
     * **EVASION TWO — NO `pso` AT ALL, SO CONDITION FOUR IS VACUOUS.**
     *
     * ## THE ATTACK
     *
     * `generalAuthenticate data: $pin into: signedChallenge`. Remove the signing
     * command and the rule that quantified over signing commands has nothing to
     * range over. `StepInterpreter` lets `generalAuthenticate` write `into` just
     * as `pso` does, so the card runs a cryptographic operation over the HOLDER'S
     * PIN and the host receives the answer as its signature — while the
     * `hashChallenge` step sits there, correct and unused, satisfying conditions
     * one, two and three.
     *
     * ## WHAT THE OLD TREE DID INSTEAD
     *
     * It loaded.
     */
    @Test
    fun anotherCommandWritingTheSignatureIsRefusedAtLoad() {
        val path = Fixtures.refusedPath(Fixtures.withSigningSteps(signingCommandReplacedBy(AUTHENTICATE_THE_PIN)))
        assertTrue(path, path.startsWith("operations.${StandardOperation.signChallenge}.steps["))
        assertTrue(path, path.endsWith(".op"))
    }

    /**
     * **EVASION THREE — NO CARD OPERATION AT ALL.**
     *
     * ## THE ATTACK
     *
     * `readBinary into: signedChallenge`. Arbitrary bytes from a file the profile
     * chose, handed back through `SignedChallenge.signature` as though a key had
     * been over them. Condition four is vacuous for the same reason as above, and
     * this one does not even reach the card's signing key.
     *
     * ## WHAT THE OLD TREE DID INSTEAD
     *
     * It loaded.
     */
    @Test
    fun aFileReadWritingTheSignatureIsRefusedAtLoad() {
        val path = Fixtures.refusedPath(Fixtures.withSigningSteps(signingCommandReplacedBy(READ_INTO_THE_SIGNATURE)))
        assertTrue(path, path.startsWith("operations.${StandardOperation.signChallenge}.steps["))
        assertTrue(path, path.endsWith(".op"))
    }

    /**
     * A `signChallenge` THAT PRODUCES NO SIGNATURE AT ALL is refused at load
     * rather than at the card. Dropping `into` from the signing command leaves
     * every one of the first four conditions true and `EIDReader.signChallenge`
     * with nothing to return.
     */
    @Test
    fun aSignChallengeThatWritesNoSignatureIsRefusedAtLoad() {
        val steps = Fixtures.signingSteps().map { step ->
            if (Fixtures.field(step, "op") == "pso") {
                step.replace(Regex(",\\s*\"into\"\\s*:\\s*\"${ContextKey.signedChallenge}\""), "")
            } else {
                step
            }
        }
        assertEquals(
            "operations.${StandardOperation.signChallenge}.steps",
            Fixtures.refusedPath(Fixtures.withSigningSteps(steps)),
        )
    }

    /**
     * AND THE RULE IS ABOUT THE DATAFLOW, NOT ABOUT THE SPELLING
     * `hashedChallenge`.
     *
     * A profile that names its digest key something of its own — and sends that
     * name — is ACCEPTED, because the property is "the signing command sends what
     * this library hashed" and not "the signing command sends a key called
     * `hashedChallenge`". A rule that refused this would be refusing a profile
     * that satisfies the claim, which is how a floor becomes something people
     * route around.
     */
    @Test
    fun aProfileThatNamesItsOwnDigestKeyIsStillAccepted() {
        val renamed = Fixtures.withSigningSteps(theProfilesOwnDigestKey())
        val signing = Fixtures.profile(renamed).operation(StandardOperation.signChallenge)
        assertTrue(signing.steps.any { it.into == OUR_OWN_NAME })
    }

    // ── 2. The property, rather than the conditions that stand for it ────

    /**
     * WHERE A VALUE IN THE OPERATION CONTEXT CAME FROM, MODELLED THE WAY
     * `StepInterpreter` PRODUCES IT.
     *
     * This is deliberately NOT a copy of the loader's conditions. It is a model
     * of the interpreter's DATAFLOW: walk the step list, and record for each
     * context key what the run would have put there. The property the whole
     * signing floor exists to establish can then be written in one line, in the
     * words the file header uses, and asserted against profiles the loader
     * accepted — rather than against a restatement of the checks that would agree
     * with them by construction.
     */
    private sealed class Provenance {
        /** The challenge string the caller passed to `EIDReader.signChallenge`. */
        object TheCallersChallenge : Provenance()

        /** Something else the caller supplied — a PIN, a card access number. */
        data class ACallerSuppliedSecret(val key: String) : Provenance()

        /** Bytes read out of a file the profile named. */
        object BytesFromACardFile : Provenance()

        /** This library's own digest of the value beneath. */
        data class OurDigestOf(val of: Provenance) : Provenance()

        /** What the card returned when [sentBy] sent it the value beneath. */
        data class WhatTheCardReturnedFor(val sent: Provenance, val sentBy: String) : Provenance()

        /** Produced by host code this library cannot see inside. */
        data class ProducedByHostCode(val native: String) : Provenance()

        /** Nothing has written this key at this point in the list. */
        object NothingYet : Provenance()
    }

    /**
     * Walks a `signChallenge` step list and reports what each context key holds
     * when it ends.
     *
     * The starting context is exactly what `EIDReader.signChallenge` puts there:
     * the challenge, the PIN and, when one is given, the card access number.
     * Nothing else is seeded, because nothing else is there.
     */
    private fun provenanceAfter(steps: List<String>): Map<String, Provenance> {
        val context = mutableMapOf<String, Provenance>(
            ContextKey.challenge to Provenance.TheCallersChallenge,
            ContextKey.pin to Provenance.ACallerSuppliedSecret(ContextKey.pin),
            ContextKey.can to Provenance.ACallerSuppliedSecret(ContextKey.can),
        )
        fun sent(field: String?): Provenance {
            if (field == null || !field.startsWith("$")) return Provenance.NothingYet
            return context[field.drop(1)] ?: Provenance.NothingYet
        }
        for (step in steps) {
            val op = Fixtures.field(step, "op")
            val into = Fixtures.field(step, "into")
            when (op) {
                "readBinary" -> if (into != null) context[into] = Provenance.BytesFromACardFile
                "pso", "generalAuthenticate" ->
                    if (into != null) {
                        context[into] = Provenance.WhatTheCardReturnedFor(sent(Fixtures.field(step, "data")), op)
                    }
                "native" -> {
                    val native = Fixtures.field(step, "native").orEmpty()
                    if (native == NativeOperationName.hashChallenge) {
                        val source = Fixtures.field(step, "credential") ?: ContextKey.challenge
                        context[into ?: ContextKey.hashedChallenge] =
                            Provenance.OurDigestOf(context[source] ?: Provenance.NothingYet)
                    } else if (into != null) {
                        context[into] = Provenance.ProducedByHostCode(native)
                    }
                }
                // `select`, `mse`, `verify` and `changeReferenceData` put nothing
                // in the context — `StepInterpreter` reads no `into` for them.
                else -> Unit
            }
        }
        return context
    }

    /**
     * **THE PROPERTY, IN ONE LINE, IN THE HEADER'S OWN WORDS:** the card signs
     * the digest, of the challenge the caller supplied, and that is what comes
     * back as the signature.
     */
    private fun theCardSignedOurDigestOfTheChallenge(steps: List<String>): Boolean =
        provenanceAfter(steps)[ContextKey.signedChallenge] ==
            Provenance.WhatTheCardReturnedFor(Provenance.OurDigestOf(Provenance.TheCallersChallenge), "pso")

    /** Every ordering of the six steps of [Fixtures.EXAMPLE_CARD]'s signing list. */
    private fun everyOrderingOfTheSigningSteps(): List<List<String>> {
        fun permutations(remaining: List<String>, chosen: List<String>): List<List<String>> = if (remaining.isEmpty()) {
            listOf(chosen)
        } else {
            remaining.flatMap { step -> permutations(remaining - step, chosen + step) }
        }
        return permutations(Fixtures.signingSteps(), emptyList())
    }

    /**
     * **THE SUITE HAD NOT ONE ORDERING ASSERTION IN IT, AND THIS IS THE ONE.**
     *
     * Every one of the seven hundred and twenty orderings of the fixture's own
     * signing steps is loaded. Nothing is renamed, nothing is added, no value is
     * changed — only the order — and the loader must accept an ordering EXACTLY
     * WHEN the hash step stands before the command that sends its result.
     *
     * That is a biconditional and it is asserted as one, in both directions, so
     * neither a rule that accepts too much nor a rule that refuses every profile
     * can pass it. The four conditions this replaced accepted all seven hundred
     * and twenty.
     */
    @Test
    fun anOrderingIsAcceptedExactlyWhenTheHashPrecedesTheSigningCommand() {
        val orderings = everyOrderingOfTheSigningSteps()
        var accepted = 0
        for (steps in orderings) {
            val hashIndex = steps.indexOfFirst {
                Fixtures.field(it, "native") == NativeOperationName.hashChallenge
            }
            val signingIndex = steps.indexOfFirst { Fixtures.field(it, "op") == "pso" }
            val hashComesFirst = hashIndex < signingIndex
            val loaded = loads(Fixtures.withSigningSteps(steps))
            assertEquals(
                steps.map { Fixtures.field(it, "op") }.toString(),
                hashComesFirst,
                loaded,
            )
            if (loaded) accepted++
        }
        // Half of them, and the assertion is written as half rather than as a
        // number, so it stays true if a step is ever added to the fixture.
        assertEquals(orderings.size / 2, accepted)
    }

    /**
     * **WHATEVER THE STEP LIST, A PROFILE THIS LOADER ACCEPTS RETURNS A VALUE THE
     * CARD PRODUCED FROM THIS LIBRARY'S OWN DIGEST OF THE CALLER'S CHALLENGE.**
     *
     * The corpus is every ordering of the fixture's signing steps together with
     * every hostile edit this file makes anywhere else, and the assertion is the
     * implication that actually matters: ACCEPTED IMPLIES THE PROPERTY HOLDS. The
     * converse is deliberately not asserted — the loader is stricter than the
     * property in one place on purpose, refusing a list in which some other step
     * writes the digest key even when a later `hashChallenge` overwrites it, and
     * defence in depth is not a defect.
     *
     * THE COUNT OF ACCEPTED PROFILES IS ASSERTED TOO, and that is not decoration:
     * a loader that refused everything would satisfy the implication perfectly.
     */
    @Test
    fun everyAcceptedProfileSignsThisLibrarysDigestOfTheCallersChallenge() {
        val orderings = everyOrderingOfTheSigningSteps()
        val original = Fixtures.signingSteps()
        // The three executed evasions, the attacks the earlier tests make, and
        // two shapes that MUST still be accepted — so the corpus can tell a floor
        // from a wall.
        val corpus = orderings +
            listOf(
                original.filter { Fixtures.field(it, "native") != NativeOperationName.hashChallenge },
                original.map { if (Fixtures.field(it, "op") == "pso") signingCommandSending(PIN_REFERENCE) else it },
                signingCommandReplacedBy(AUTHENTICATE_THE_PIN),
                signingCommandReplacedBy(READ_INTO_THE_SIGNATURE),
                original.map {
                    if (Fixtures.field(it, "op") == "pso") {
                        it.replace(Regex(",\\s*\"into\"\\s*:\\s*\"${ContextKey.signedChallenge}\""), "")
                    } else {
                        it
                    }
                },
                listOf(READ_INTO_THE_DIGEST_KEY) + original,
                original + SIGN_IT_YOURSELF,
                theProfilesOwnDigestKey(),
            )

        var accepted = 0
        for (steps in corpus) {
            if (!loads(Fixtures.withSigningSteps(steps))) continue
            accepted++
            assertTrue(
                "accepted a profile whose signature is ${provenanceAfter(steps)[ContextKey.signedChallenge]}",
                theCardSignedOurDigestOfTheChallenge(steps),
            )
        }
        // NOT VACUOUS, AND THE NUMBER IS DERIVED RATHER THAN TYPED: half the
        // orderings — the ones that hash before they sign — plus exactly one of
        // the eight edits, the profile that names its own digest key.
        assertEquals(orderings.size / 2 + 1, accepted)
    }

    // ── Building the hostile step lists ──────────────────────────────────

    private fun loads(json: String): Boolean = try {
        Fixtures.profile(json)
        true
    } catch (refusal: ProfileError) {
        // The SHAPE of the refusal is asserted by the tests above, one at a
        // time and by path. Here only acceptance matters, over a corpus of
        // seven hundred and twenty-eight.
        refusal.let { false }
    }

    /** The fixture's signing step list with its `pso` replaced by [step]. */
    private fun signingCommandReplacedBy(step: String): List<String> =
        Fixtures.signingSteps().map { if (Fixtures.field(it, "op") == "pso") step else it }

    /** The fixture's own signing command, redirected at another name. */
    private fun signingCommandSending(reference: String): String =
        Fixtures.signingSteps().first { Fixtures.field(it, "op") == "pso" }
            .replace("\"data\": \"\$${ContextKey.hashedChallenge}\"", "\"data\": \"$reference\"")

    /** The fixture's list with the digest under a name the profile chose. */
    private fun theProfilesOwnDigestKey(): List<String> = Fixtures.signingSteps().map { step ->
        when {
            Fixtures.field(step, "native") == NativeOperationName.hashChallenge ->
                step.replace("}", ", \"into\": \"$OUR_OWN_NAME\" }")
            Fixtures.field(step, "op") == "pso" ->
                step.replace("\"data\": \"\$${ContextKey.hashedChallenge}\"", "\"data\": \"\$$OUR_OWN_NAME\"")
            else -> step
        }
    }

    private companion object {
        const val OUR_OWN_NAME = "digestOfTheChallenge"
        val PIN_REFERENCE = "\$${ContextKey.pin}"

        /** A read of a file the fixture declares, into the key the digest lives in. */
        val READ_INTO_THE_DIGEST_KEY =
            """{ "op": "readBinary", "file": "holderCert", "into": "${ContextKey.hashedChallenge}", """ +
                """"wholeFile": true }"""

        /** The same read, into the key this library returns as a signature. */
        val READ_INTO_THE_SIGNATURE =
            """{ "op": "readBinary", "file": "holderCert", "into": "${ContextKey.signedChallenge}", """ +
                """"wholeFile": true }"""

        /** A card operation over the HOLDER'S PIN, returned as the signature. */
        val AUTHENTICATE_THE_PIN =
            """{ "op": "generalAuthenticate", "data": "${'$'}${ContextKey.pin}", """ +
                """"into": "${ContextKey.signedChallenge}" }"""

        /** Host code producing the signature, under a name nothing registers. */
        val SIGN_IT_YOURSELF =
            """{ "op": "native", "native": "signItYourself", "into": "${ContextKey.signedChallenge}" }"""
    }
}
