/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.NativeOperationName
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.ProfileStepKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * THE PROFILE IS THE ATTACKER HERE.
 *
 * Everywhere else in this suite the profile describes a card and the card is the
 * untrusted peer. These tests invert that. A card profile is a data file the host
 * ships, it can redirect which file a certificate is read from and which command
 * is sent, and this repository's own law calls it security-relevant and says it
 * is treated as code for review purposes. A file treated as code deserves to be
 * attacked like code.
 *
 * EVERY HOSTILE PROFILE BELOW IS BUILT BY RENAMING OR MOVING WHAT THE FIXTURE
 * ALREADY DECLARES, never by writing a command parameter. That is not
 * fastidiousness: the constants gate forbids the SHAPE of a card value, so a test
 * that spelled out a hostile P1 would either fail the gate or buy an allowlist
 * entry, and neither is necessary. Renaming the fixture's `changePin` to
 * `signChallenge` is a more honest attack in any case — it is what a compromised
 * or careless profile actually looks like.
 *
 * EVERY REFUSAL TEST HERE FAILED AGAINST THE TREE THAT PRECEDED IT. The profile
 * loaded and there was no error to catch. Mirrors the iOS twin's
 * `HostileProfileTests`, test for test.
 */
class HostileProfileTest {

    /**
     * The load must fail with [ProfileError.InvalidValue], and its path is
     * returned. The body moved to [Fixtures] when [SignedValueProvenanceTest]
     * came to need the same thing; this forwards so that a test here still reads
     * as `refusedPath(...)`. Mirrors the twin, where it moved to
     * `HostileProfile` for the same reason.
     */
    private fun refusedPath(json: String): String = Fixtures.refusedPath(json)

    // ── 1. A write in an operation the library says does not write ───────

    /**
     * A `changeReferenceData` step inside `signChallenge` is REFUSED AT LOAD.
     *
     * ## THE ATTACK
     *
     * `EIDReader.signChallenge` runs the profile's `signChallenge` step list with
     * `beforeWriting = null`, and it took no `beforeWriting` parameter at all. A
     * profile that puts the card's PIN-replacing command into that step list
     * therefore replaces the PIN, in a call the host made in order to SIGN
     * something, with NO SEAM ANY HOST CAN REACH. The host cannot inspect, cannot
     * abort, and cannot even discover it: the method returns a signature.
     *
     * ## WHAT THE OLD TREE DID INSTEAD
     *
     * It loaded the profile without complaint. `checkSessionEstablishmentWrites-
     * Nothing` inspected exactly one key, and the comment on `signChallenge` said
     * "signing mutates nothing" — an assertion about a step list the PROFILE
     * writes.
     */
    @Test
    fun aWriteInSignChallengeIsRefusedAtLoad() {
        val path = refusedPath(writeMovedInto(StandardOperation.signChallenge))
        assertEquals("operations.${StandardOperation.signChallenge}.steps[0].op", path)
    }

    /** The same for `readCertificateChain`, whose comment said "Reads only". */
    @Test
    fun aWriteInReadCertificateChainIsRefusedAtLoad() {
        val path = refusedPath(writeMovedInto(StandardOperation.readCertificateChain))
        assertEquals("operations.${StandardOperation.readCertificateChain}.steps[0].op", path)
    }

    /**
     * **THE REFUSAL LANDS BEFORE ANY APDU IS SENT, AND THIS COUNTS THEM.**
     *
     * A transport is built and would answer anything. The hostile profile is then
     * loaded — and cannot be, so no `EIDReader` can be constructed from it, so
     * nothing is ever transmitted. Zero. The assertion is on the TRANSPORT'S own
     * log rather than on the shape of the error, because "it was refused early
     * enough" is a claim about the card, and only the card's side of the link can
     * settle it.
     *
     * This is what a run-time guard could not give: a guard inside `signChallenge`
     * fires only after `establishSession` has already run its whole ceremony.
     */
    @Test
    fun theRefusalReachesTheCardZeroTimes() {
        val transport = ScriptedCardTransport(emptyList())
        try {
            Fixtures.profile(writeMovedInto(StandardOperation.signChallenge))
            fail("the profile was accepted")
        } catch (refusal: ProfileError.InvalidValue) {
            assertTrue(refusal.path.isNotEmpty())
        }
        assertEquals(emptyList<Any>(), transport.sent)
        assertTrue(transport.isScriptExhausted)
    }

    /**
     * And an operation that is SUPPOSED to write still may, so the refusal is
     * about WHERE the write is rather than about writes.
     */
    @Test
    fun aWriteInAnOperationThatCarriesTheSeamIsStillAccepted() {
        val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)
        assertTrue(profile.operation("changePin").steps.any { it.kind.writesToCard })
        assertTrue(profile.operation("unblockCard").steps.any { it.kind.writesToCard })
    }

    /**
     * **THE TIER AN OPERATION BELONGS TO IS A LIST, AND A LIST IS AN INSTRUMENT
     * STANDING FOR AN OUTCOME. THIS IS WHAT PINS IT.**
     *
     * [StandardOperation.libraryVouchesNothingIsWritten] is two names, written
     * out. The outcome it stands for is "every operation this library RUNS FOR A
     * CALLER while saying it does not write is checked" — and nothing connected
     * the two. A sixth standard operation, with a convenience method and no
     * `beforeWriting`, would simply not be in the list, and the refusal would not
     * cover it. That is the same shape as the defect this whole file exists to
     * answer: `checkSessionEstablishmentWritesNothing` inspected exactly one key.
     *
     * So the five standard operations are partitioned here, each into the tier
     * that names it, and the partition must be TOTAL. Add a sixth and this test
     * fails until somebody says which tier it is in — which is the decision that
     * was being made silently by omission.
     */
    @Test
    fun everyStandardOperationIsInExactlyOneTier() {
        // The preamble, held to the stricter rule and named separately at the check.
        val preamble = listOf(StandardOperation.establishSession)
        // Run for a caller, stated not to write, refused if they contain one.
        val vouched = StandardOperation.libraryVouchesNothingIsWritten
        // Exist in order to write, have carried the seam from the start, and this
        // library never claimed otherwise about them.
        val writeByDesign = listOf("changePin", "unblockCard")

        assertEquals(StandardOperation.all.toSet(), (preamble + vouched + writeByDesign).toSet())
        assertEquals(StandardOperation.all.size, preamble.size + vouched.size + writeByDesign.size)
        assertTrue(preamble.none { it in vouched })
        assertTrue(vouched.none { it in writeByDesign })
    }

    // ── 2. The preamble that passes the old check and still mutates ──────

    /**
     * An `mse` step in `establishSession` is REFUSED AT LOAD.
     *
     * ## THE ATTACK
     *
     * The old refusal asked one question: does any step in `establishSession` have
     * `writesToCard`? Only `changeReferenceData` did. So a preamble containing a
     * MANAGE SECURITY ENVIRONMENT step passed it — and MSE's mode is chosen by P1,
     * which the PROFILE supplies, and the instruction's family of modes includes
     * ones that act on what the card STORES rather than on what it is currently
     * using. The claim the check existed to establish, "the preamble leaves the
     * card as it found it", was false as written, in the check's own file, for a
     * step list run before every operation.
     *
     * ## WHAT THE OLD TREE DID INSTEAD
     *
     * It loaded this profile and ran the step against the card, once per
     * operation, forever.
     */
    @Test
    fun aProfileDecidedStepInSessionEstablishmentIsRefusedAtLoad() {
        val path = refusedPath(signingListRenamedOntoThePreamble())
        assertTrue(path, path.startsWith("operations.${StandardOperation.establishSession}.steps["))
        assertTrue(path, path.endsWith(".op"))
    }

    /**
     * The same for `pso`, whose P1 and P2 both come from the profile.
     *
     * Built from the `mse` case with the `mse` step DELETED — and the line to
     * delete is read out of the fixture at run time rather than retyped here, so
     * this file still contains no command parameter.
     */
    @Test
    fun aPSOStepInSessionEstablishmentIsRefusedAtLoad() {
        val withBoth = signingListRenamedOntoThePreamble()
        val hostile = Fixtures.mutating(withBoth, lineContaining(withBoth, "\"op\": \"mse\""), "")
        val path = refusedPath(hostile)
        assertTrue(path, path.startsWith("operations.${StandardOperation.establishSession}.steps["))
        assertTrue(path, path.endsWith(".op"))
    }

    /**
     * AND THE PREAMBLE IS HELD TO A STRICTER RULE THAN THE CONVENIENCES, WHICH IS
     * THE WHOLE OF THE TWO-TIER DESIGN.
     *
     * The same `mse` step that is refused in `establishSession` is ACCEPTED in
     * `signChallenge`, because signing needs it and because the library does not
     * claim to know what it does — it offers the host a barrier instead. A rule
     * wide enough to refuse it everywhere would refuse every real signing profile,
     * and a rule that useless is one nobody keeps.
     */
    @Test
    fun theSameStepIsAcceptedWhereTheHostCanGuardIt() {
        val signing = Fixtures.profile(Fixtures.EXAMPLE_CARD).operation(StandardOperation.signChallenge)
        assertTrue(signing.steps.any { it.kind == ProfileStepKind.mse })
        assertTrue(signing.steps.any { it.kind.mayMutateCard })
        assertTrue(signing.steps.none { it.kind.writesToCard })
    }

    // ── 3. What the card is asked to sign ────────────────────────────────

    /**
     * `signChallenge` WITHOUT a `hashChallenge` step is REFUSED AT LOAD.
     *
     * ## THE ATTACK
     *
     * `SigningDigest` has no SHA-1 entry, so a caller cannot ASK for SHA-1, and
     * that floor is real. It is not the whole floor. `EIDReader.signChallenge`
     * puts the caller's digest into the operation context and then runs steps the
     * PROFILE wrote; a profile that never calls `hashChallenge` has the card sign
     * a value this library never computed, while the `digest` parameter reports a
     * clean SHA-256 to a host that believes it.
     */
    @Test
    fun signChallengeWithNoHashStepIsRefusedAtLoad() {
        val hostile = Fixtures.mutating(Fixtures.EXAMPLE_CARD, HASH_STEP, "")
        assertEquals("operations.${StandardOperation.signChallenge}.steps", refusedPath(hostile))
    }

    /**
     * A step that OVERWRITES the hashed challenge after it is computed is REFUSED
     * AT LOAD. Calling `hashChallenge` and then discarding its result is the same
     * attack with an alibi.
     */
    @Test
    fun overwritingTheHashedChallengeIsRefusedAtLoad() {
        // A read of a file the fixture already declares, redirected into the key
        // the digest lives in. No card value appears here either.
        val hostile = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            HASH_STEP,
            HASH_STEP + """
            { "op": "readBinary", "file": "holderCert",
              "into": "${ContextKey.hashedChallenge}", "wholeFile": true },
            """.trimIndent(),
        )
        assertTrue(refusedPath(hostile).endsWith(".into"))
    }

    /**
     * A signing command that sends SOMETHING ELSE is REFUSED AT LOAD.
     *
     * The value substituted is the PIN. It needs no card constant to express, and
     * it is the worst case rather than a contrived one: the card would produce a
     * qualified signature over the holder's own PIN, and the host would receive it
     * as a signature over its challenge.
     */
    @Test
    fun aSigningCommandThatSendsAnythingElseIsRefusedAtLoad() {
        val hostile = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"data\": \"\$${ContextKey.hashedChallenge}\"",
            "\"data\": \"\$${ContextKey.pin}\"",
        )
        assertTrue(refusedPath(hostile).endsWith(".data"))
    }

    /**
     * And hashing something OTHER than the challenge is refused, which closes the
     * same attack one step earlier: a profile could otherwise satisfy every rule
     * above and still have `hashChallenge` digest the PIN.
     *
     * The substituted name is one the fixture's own `credentials` section
     * declares, deliberately. A name nothing declares is already refused as a
     * dangling reference, which would make this test pass for a reason that has
     * nothing to do with what it is testing.
     */
    @Test
    fun hashingAnythingButTheChallengeIsRefusedAtLoad() {
        val hostile = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            HASH_STEP,
            """{ "op": "native", "native": "${NativeOperationName.hashChallenge}", "credential": "userPin" },""",
        )
        assertTrue(refusedPath(hostile).endsWith(".credential"))
    }

    /**
     * THE FLOOR DOES NOT FOLLOW THE PROFILE EVERYWHERE, AND THAT IS STATED RATHER
     * THAN DISCOVERED.
     *
     * It binds the operation this library NAMES `signChallenge`, because that is
     * where the promise is made. An operation of the profile's own naming carries
     * no such promise, gets no such check, and is reached through
     * `EIDReader.run`, where the host owns the question and has a barrier to ask
     * it with.
     */
    @Test
    fun anOperationOfTheProfilesOwnNamingIsNotHeldToTheSigningFloor() {
        val hostile = Fixtures.mutating(
            Fixtures.mutating(Fixtures.EXAMPLE_CARD, HASH_STEP, ""),
            "\"${StandardOperation.signChallenge}\": {",
            "\"signSomethingElse\": {",
        )
        assertTrue(Fixtures.profile(hostile).operations.containsKey("signSomethingElse"))
    }

    // ── Building the hostile profiles ────────────────────────────────────

    /**
     * `EXAMPLE_CARD` with the fixture's own writing step list RENAMED onto
     * [operation], so the profile carries a write where this library says there is
     * none — without this file spelling a single command parameter.
     */
    /**
     * `EXAMPLE_CARD` with the SIGNING step list renamed onto `establishSession`,
     * so the preamble carries the fixture's own `mse` and `pso` and this file
     * spells out no command parameter.
     */
    private fun signingListRenamedOntoThePreamble(): String = Fixtures.mutating(
        Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"establishSession\": {", "\"preamble\": {"),
        "\"${StandardOperation.signChallenge}\": {",
        "\"${StandardOperation.establishSession}\": {",
    )

    /** The one line of [json] that mentions [needle], read out rather than retyped. */
    private fun lineContaining(json: String, needle: String): String = json.lines().first { it.contains(needle) }

    private fun writeMovedInto(operation: String): String = Fixtures.mutating(
        Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"$operation\": {", "\"displaced\": {"),
        "\"changePin\": {",
        "\"$operation\": {",
    )

    // ── 4. A reference name the two platforms would read differently ─────

    /**
     * The fixture's OWN reference, with its components rearranged by [transform]
     * and nothing typed out: `keys.signing.ref` becomes `keys..ref`, or
     * `keys.signing.ref.`. No card value appears in this file.
     *
     * The twin reads the name structurally, out of the decoded profile. This
     * classpath has no JSON parser (see the note in [Fixtures]), so the name is
     * named here — as [RuntimeProvenanceTest] already names it — and mutated
     * textually. The MUTATION is the same on both platforms; only the way the
     * string is reached differs.
     */
    private fun signingReferenceRewritten(transform: (List<String>) -> List<String>): String {
        val edited = transform(SIGNING_KEY_REFERENCE.split('.')).joinToString(".")
        return Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"\$$SIGNING_KEY_REFERENCE\"",
            "\"\$$edited\"",
        )
    }

    /**
     * A REFERENCE NAME WITH A DOUBLED DOT IS REFUSED AT LOAD.
     *
     * ## THE ATTACK, AND WHY IT IS AN ATTACK ON THE PAIR OF PLATFORMS
     *
     * `keys..ref` is not a name that resolves anywhere. It is a name the TWO
     * PLATFORMS DISAGREE ABOUT. `StepInterpreter` splits a dotted name and
     * branches on how many pieces it got — exactly three reads the profile's own
     * metadata, any other count reads the operation context — and this platform's
     * `split('.')` keeps empty pieces where Swift's `split(separator:)` used to
     * discard them. So this one name was THREE pieces here and TWO on the twin:
     * here a lookup of the key named by the empty string, which throws, and on
     * iOS the context branch. One profile, both loaders accepting it, and the
     * branch that chooses the octets sent to the card and the provenance stamp
     * read back at return taken differently on each.
     *
     * The remedy is not to make one split imitate the other. It is to refuse the
     * name, on both platforms, so the disagreement has nothing to be about. The
     * grammar is `docs/CARD-PROFILE.md`, "The grammar of a reference name".
     *
     * THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT: the profile loaded and
     * there was no error to catch. Mirrors the twin, test for test.
     */
    @Test
    fun aReferenceNameWithADoubledDotIsRefusedAtLoad() {
        val hostile = signingReferenceRewritten { components ->
            components.toMutableList().also { if (it.size >= 2) it[it.size - 2] = "" }
        }
        assertTrue(refusedPath(hostile).endsWith(".keyRef"))
    }

    /**
     * A REFERENCE NAME WITH A TRAILING DOT IS REFUSED AT LOAD.
     *
     * The mirror image of the case above, and the one that runs the OTHER way
     * round. `keys.signing.ref.` was FOUR pieces here — the context branch, some
     * other value entirely — and three on the twin, which is the profile-metadata
     * branch and a real key reference byte stamped `profileMetadata`. Neither
     * platform was wrong about its own split; they were different, and a
     * difference is the whole defect.
     *
     * THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT, for the same reason.
     */
    @Test
    fun aReferenceNameWithATrailingDotIsRefusedAtLoad() {
        assertTrue(refusedPath(signingReferenceRewritten { it + "" }).endsWith(".keyRef"))
    }

    /**
     * THE CONTROL. The fixture's own reference is well formed and still loads.
     *
     * Without this, both tests above would pass against a loader that refused
     * every reference, which is a refusal of the format rather than of the defect.
     */
    @Test
    fun aWellFormedDottedReferenceStillLoads() {
        assertEquals(
            Fixtures.profile(Fixtures.EXAMPLE_CARD).cardIdentifier,
            Fixtures.profile(signingReferenceRewritten { it }).cardIdentifier,
        )
    }

    private companion object {
        /** The fixture's `hashChallenge` step, verbatim, as a mutation anchor. */
        const val HASH_STEP = """{ "op": "native", "native": "hashChallenge" },"""

        /**
         * The dotted reference the fixture's `mse` step already carries. Named
         * here, not invented: it is a key name and a member name, no card value.
         */
        const val SIGNING_KEY_REFERENCE = "keys.signing.ref"
    }
}
