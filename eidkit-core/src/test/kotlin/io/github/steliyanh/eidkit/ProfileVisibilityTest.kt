/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardProfile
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
}
