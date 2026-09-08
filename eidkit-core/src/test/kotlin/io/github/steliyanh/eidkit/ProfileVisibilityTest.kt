/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.ProfileError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE LOADER IS THE ONLY DOOR INTO A [CardProfile], AND THIS PROVES IT AT RUN
 * TIME RATHER THAN BY READING THE SOURCE.
 *
 * ## WHY THIS SUITE EXISTS
 *
 * Every load-time invariant this library holds lives in `CardProfileLoader`: the
 * refusal of a preamble that may mutate the card, the refusal of a write in an
 * operation the library says does not write, the signing floor, the acyclic
 * `under` check, referential integrity, the schema version. A public constructor
 * on [CardProfile] is a second door into the same room with no lock on it — a
 * host could assemble by hand the exact profile the loader exists to refuse, hand
 * it to `EIDReader`, and every one of those checks would simply not have
 * happened. The stronger the refusals become, the more that door is worth.
 *
 * The iOS twin never had it: Swift makes a memberwise initialiser internal unless
 * it is written out.
 *
 * ## WHY REFLECTION AND NOT "IT SAYS `private` IN THE SOURCE"
 *
 * BECAUSE `internal` WOULD HAVE LOOKED LIKE A FIX AND WOULD NOT HAVE BEEN ONE.
 * Kotlin compiles an `internal` constructor to a PUBLIC JVM constructor. It stops
 * a Kotlin consumer and does nothing at all to a Java one. Mirroring the twin's
 * KEYWORD would have mirrored the appearance of the property rather than the
 * property — which is exactly what `docs/API-NAMES.md` rule 1 forbids — and no
 * test that read the source could have told the difference. Only the class file
 * can, so that is what is asserted.
 */
class ProfileVisibilityTest {

    /**
     * [CardProfile] EXPOSES NO CONSTRUCTOR A CONSUMER CAN CALL.
     *
     * Synthetic members are excluded because the compiler emits one to give the
     * companion factory access to the private constructor, and `javac` refuses to
     * reference a synthetic member — so it is not a door in any language.
     *
     * THIS FAILED AGAINST THE PRECEDING TREE, where the constructor was `public`
     * and this list had one entry in it.
     */
    @Test
    fun theProfileConstructorIsNotOnThePublicSurface() {
        val callable = CardProfile::class.java.constructors.filterNot { it.isSynthetic }
        assertEquals(
            "a consumer can construct a CardProfile directly and walk past every load-time refusal: $callable",
            emptyList<Any>(),
            callable,
        )
    }

    /**
     * AND THE DOOR THAT IS SHUT IS THE ONE THAT LED SOMEWHERE.
     *
     * The hostile profile of `HostileProfileTest` — a write in the operation this
     * library says does not write — is refused by the loader. With no constructor
     * to route around it, refused at load is refused, full stop. The two halves
     * are one property and this test is where they are stated together.
     */
    @Test
    fun aRefusedProfileCannotBeAssembledByHandInstead() {
        val hostile = Fixtures.mutating(
            Fixtures.mutating(
                Fixtures.EXAMPLE_CARD,
                "\"${StandardOperation.signChallenge}\": {",
                "\"displaced\": {",
            ),
            "\"changePin\": {",
            "\"${StandardOperation.signChallenge}\": {",
        )
        try {
            Fixtures.profile(hostile)
            throw AssertionError("the loader accepted a write in signChallenge")
        } catch (expected: ProfileError.InvalidValue) {
            assertTrue(expected.path.startsWith("operations.${StandardOperation.signChallenge}.steps["))
        }
        assertTrue(CardProfile::class.java.constructors.none { !it.isSynthetic })
    }

    /** The control: loading a good profile still works, and is still the way in. */
    @Test
    fun aProfileIsStillObtainedByLoadingOne() {
        val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)
        assertEquals("1.0", profile.schemaVersion)
        assertTrue(profile.operations.containsKey(StandardOperation.establishSession))
    }

    // ── The provenance stamp, and what `internal` is worth on this platform ──

    /**
     * THE STAMP-REACHING MEMBERS OF [OperationContext] ARE NOT CALLABLE FROM JAVA
     * SOURCE.
     *
     * ## WHAT THIS IS ABOUT
     *
     * `ValueProvenance`'s argument that a stamp cannot be forged rests, in its
     * fourth part, on [OperationContext]'s public `set` being THE ONLY WRITE
     * AVAILABLE OUTSIDE THIS MODULE. `record`, `snapshot` and the
     * `currentStepAttribution` accessors are `internal`, and on the twin
     * `internal` makes the forging sequence inexpressible.
     *
     * **IT DOES NOT DO THAT HERE.** Kotlin compiles an `internal` member to a
     * PUBLIC JVM method with a mangled name. `javap` on the built class showed
     *
     *     public final void record$eidkit_android_eidkit_core(...)
     *     public final void setCurrentStepAttribution$eidkit_android_eidkit_core(...)
     *
     * and a Java-source host in the same process could call the second and then
     * the first, with no reflection at all, and place any `ValueProvenance` it
     * liked under any name — including the exact `CardResponse(LibrarysDigest(...),
     * pso)` that `signatureThisLibraryCanVouchFor` requires, plus the ledger entry
     * it counts. That is the same defect this file already records for
     * [CardProfile]'s constructor, one class along.
     *
     * `@JvmSynthetic` closes the JAVA-SOURCE half of it: `javac` refuses to
     * reference a synthetic member, so the sequence stops being expressible in
     * Java as it already was in Kotlin. IT CLOSES NOTHING ELSE, and
     * `ValueProvenance`'s header now says so rather than claiming a guarantee the
     * platform does not give.
     *
     * ## WHY THE CLASS FILE AND NOT THE SOURCE
     *
     * For the reason this file already gives about the constructor: reading
     * `internal` in the source is reading the KEYWORD, not the property. Only the
     * class file can tell whether `javac` would accept the call.
     *
     * THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT, with all four members
     * listed as callable.
     */
    @Test
    fun theStampReachingMembersAreInvisibleToJava() {
        val declared = OperationContext::class.java.declaredMethods
        for (base in STAMP_REACHING) {
            val named = declared.filter { it.name == base || it.name.startsWith(base + "\u0024") }
            assertTrue(
                "no member named '$base' on OperationContext — renamed? this test then checks nothing",
                named.isNotEmpty(),
            )
            assertEquals(
                "a Java-source host can call these and stamp a value with a provenance of its own " +
                    "choosing: ${named.filterNot { it.isSynthetic }.map { it.name }}",
                emptyList<String>(),
                named.filterNot { it.isSynthetic }.map { it.name },
            )
        }
    }

    /**
     * THE CONTROL, AND IT IS NOT OPTIONAL HERE.
     *
     * The assertion above passes trivially against a class with no such members
     * and against one where EVERYTHING is synthetic. The members a host is
     * SUPPOSED to reach must still be reachable, or `@JvmSynthetic` was applied to
     * the mechanism's public face and the seam a host writes its pre-write check
     * against has been closed by mistake.
     */
    @Test
    fun theMembersAHostIsMeantToReachAreStillCallableFromJava() {
        val declared = OperationContext::class.java.declaredMethods
        for (base in listOf("set", "get", "provenanceOf", "getValues", "getKeptCardAnswers")) {
            val callable = declared.filter { it.name == base && !it.isSynthetic }
            assertTrue("OperationContext.$base is not callable from Java any more", callable.isNotEmpty())
        }
    }

    private companion object {
        /**
         * The members of [OperationContext] whose invisibility `ValueProvenance`'s
         * fourth argument relies on: the interpreter's own write, the copy handed
         * to a pre-write check, and the attribution a write through the public
         * `set` is stamped with. Base names — the JVM mangles an `internal`
         * member's name and the mangling is not part of the contract.
         */
        val STAMP_REACHING = listOf(
            "record",
            "snapshot",
            "getCurrentStepAttribution",
            "setCurrentStepAttribution",
        )
    }
}
