/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.profile.StatusWordMapping
import io.github.steliyanh.eidkit.profile.StatusWordPattern
import io.github.steliyanh.eidkit.profile.StatusWordTable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE TYPED-ERROR REWORK, TESTED AT THE POINT THAT MATTERS: no code path may
 * need an error's TEXT to decide what to do next.
 *
 * Architecture §2.4 row 7. The predecessors both had a `decodeError()` — the
 * Android one returned a String the caller string-matched, the iOS one compared
 * `errMsg == "Security status not satisfied"` — against tables that existed on
 * both platforms and returned different strings.
 */
class StatusWordTableTest {

    private fun pattern(text: String) = requireNotNull(StatusWordPattern.parse(text))

    private fun table(vararg entries: Pair<String, StatusWordMapping>) =
        StatusWordTable(entries.map { pattern(it.first) to it.second })

    private fun known(error: StatusWordMapping.KnownError) = StatusWordMapping.Known(error)

    // ── Patterns ─────────────────────────────────────────────────────────

    @Test
    fun aPatternIsFourNibblesOfHexOrWildcard() {
        assertNull("too short", StatusWordPattern.parse("63C"))
        assertNull("too long", StatusWordPattern.parse("63C22"))
        assertNull("not hexadecimal", StatusWordPattern.parse("63CZ"))
        assertNotNull("all wildcards is a legal pattern", StatusWordPattern.parse("????"))
        assertEquals(3, pattern("63C?").specificity)
        // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
        assertEquals(4, pattern("6300").specificity)
        assertEquals(0, pattern("????").specificity)
    }

    @Test
    fun aPatternIsCaseInsensitiveOnTheWayIn() {
        // A profile author writing lower case must get the same table as one
        // writing upper case, and the rendering both are compared against is
        // the one StatusWord produces.
        val lower = requireNotNull(StatusWordPattern.parse("63c?"))
        assertEquals("63C?", lower.pattern)
        // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
        assertTrue(lower.matches(StatusWord(0x63C2)))
    }

    @Test
    fun matchingIgnoresOnlyTheWildcardNibbles() {
        val family = pattern("63C?")
        assertTrue(family.matches(StatusWord(0x63C0)))
        assertTrue(family.matches(StatusWord(0x63CF)))
        assertTrue("a fixed nibble must not be ignored", !family.matches(StatusWord(0x63D0)))
        // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
        assertTrue(!family.matches(StatusWord(0x6300)))
    }

    // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
    @Test
    fun theWildcardNibbleIsOnlyReadWhenThereIsOne() {
        assertEquals(2, pattern("63C?").wildcardNibble(StatusWord(0x63C2)))
        assertNull("an exact pattern has no nibble to recover", pattern("63C2").wildcardNibble(StatusWord(0x63C2)))
    }

    // ── The ISO defaults ─────────────────────────────────────────────────

    @Test
    fun theRetryCounterIsRecoveredFromTheWildcardNibble() {
        // spec-cite ISO 7816-4 §5.1.3 — the 63Cx family, where the last nibble
        // is the number of further attempts. Generic to every ISO 7816 card.
        val table = table()
        assertEquals(2, (table.error(StatusWord(0x63C2)) as CardError.WrongPin).attemptsLeft)
        assertEquals(1, (table.error(StatusWord(0x63C1)) as CardError.WrongPin).attemptsLeft)
        assertEquals(0, (table.error(StatusWord(0x63C0)) as CardError.WrongPin).attemptsLeft)
    }

    @Test
    fun theGenericMeaningsAreTheOnesTheStandardAssigns() {
        val table = table()
        // spec-cite ISO 7816-4 §5.1.3, table 6 — generic interindustry status
        // words. No card reinterprets anything here; one that does says so in
        // its own profile.
        assertEquals(CardError.AuthenticationMethodBlocked, table.error(StatusWord(0x6983)))
        assertEquals(CardError.ConditionsOfUseNotSatisfied, table.error(StatusWord(0x6985)))
        assertEquals(CardError.SecurityStatusNotSatisfied, table.error(StatusWord(0x6982)))
        // spec-cite ISO 7816-4 §5.1.3, table 6 — file not found, and
        // verification failed with no counter.
        assertEquals(CardError.FileNotFound, table.error(StatusWord(0x6A82)))
        assertEquals(CardError.VerificationFailed, table.error(StatusWord(0x6300)))
    }

    @Test
    fun successIsNotAnError() {
        // spec-cite ISO 7816-4 §5.1.3 — 9000, normal processing, which is the
        // one status word that is not an error.
        assertNull(table().error(StatusWord.success))
        // And a table with entries still says nothing about success.
        assertNull(table("9000" to known(StatusWordMapping.KnownError.fileNotFound)).error(StatusWord.success))
    }

    @Test
    fun anUnmappedStatusWordSurfacesAsItself() {
        // spec-cite ISO 7816-4 §5.1.3 — 6Fxx, no precise diagnosis.
        // Never as a sentence, and never as "unknown". The caller gets the
        // bytes and decides.
        val unmapped = StatusWord(0x6F00)
        assertEquals(unmapped, (table().error(unmapped) as CardError.UnexpectedStatusWord).statusWord)
    }

    // ── Precedence ───────────────────────────────────────────────────────

    @Test
    fun anExactPatternBeatsAWildcardOne() {
        // The specificity sort, at the boundary where it matters: one member of
        // the retry-counter family is given a different meaning, and the rest of
        // the family keeps the generic one.
        // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
        val table = table("63C0" to known(StatusWordMapping.KnownError.authenticationMethodBlocked))
        assertEquals(CardError.AuthenticationMethodBlocked, table.error(StatusWord(0x63C0)))
        assertEquals(3, (table.error(StatusWord(0x63C3)) as CardError.WrongPin).attemptsLeft)
    }

    @Test
    fun aProfileCanGiveAStatusWordACardSpecificMeaning() {
        // spec-cite ISO 7816-4 §5.1.3 — 6Fxx, no precise diagnosis.
        // THE MECHANISM THAT KEEPS CARD KNOWLEDGE OUT OF THE LIBRARY: the
        // profile names the meaning and the library carries it opaquely, so no
        // reinterpretation of a generic status word is ever compiled in here.
        val table = table("6F01" to StatusWordMapping.Custom("EXAMPLE_CARD_ASLEEP"))
        val resolved = table.error(StatusWord(0x6F01)) as CardError.ProfileDefined
        assertEquals("EXAMPLE_CARD_ASLEEP", resolved.name)
        assertEquals(StatusWord(0x6F01), resolved.statusWord)
    }

    // spec-cite ISO 7816-4 §5.1.3 — 6Fxx, no precise diagnosis.
    @Test
    fun aProfileEntryOutranksTheISODefaultItReplaces() {
        // Same pattern, same specificity: the profile's entry must still win,
        // which is what the ISO defaults being merged in SECOND buys.
        // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
        val table = table("6A82" to StatusWordMapping.Custom("EXAMPLE_SLOT_EMPTY"))
        assertEquals(
            "EXAMPLE_SLOT_EMPTY",
            (table.error(StatusWord(0x6A82)) as CardError.ProfileDefined).name,
        )
    }

    /**
     * A TABLE BUILT WITHOUT THE ISO DEFAULTS KNOWS ONLY WHAT IT WAS GIVEN.
     *
     * This is the flag the step-local override table is built with, and the
     * reason it exists: see `NegativeMatrixTest` for the precedence inversion it
     * prevents.
     */
    @Test
    fun aTableBuiltWithoutTheDefaultsCarriesNoneOfThem() {
        val bare = StatusWordTable(emptyList(), includeISODefaults = false)
        // "I do not know this one" is `UnexpectedStatusWord`, and that is what a
        // caller falls through on. It is NOT null: null means success, and a
        // table that answered null for an unknown failure would turn every
        // unmapped error into a silent pass.
        // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
        assertTrue(bare.error(StatusWord(0x6A82)) is CardError.UnexpectedStatusWord)
        assertTrue(bare.error(StatusWord(0x63C2)) is CardError.UnexpectedStatusWord)
        assertNull("success is the only thing that is not an error", bare.error(StatusWord.success))

        // And with the defaults merged in, the same table answers the ISO
        // meaning — which is the whole difference the flag makes.
        val merged = StatusWordTable(emptyList(), includeISODefaults = true)
        assertEquals(CardError.FileNotFound, merged.error(StatusWord(0x6A82)))
    }

    // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
    @Test
    fun aWildcardOnlyEntryCatchesEverythingItIsAskedAbout() {
        // The least specific pattern possible, which must sort last and so must
        // never pre-empt anything the profile said more precisely.
        val table = table(
            "????" to StatusWordMapping.Custom("CATCH_ALL"),
            // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
            "6982" to StatusWordMapping.Custom("SPECIFIC"),
        )
        assertEquals("SPECIFIC", (table.error(StatusWord(0x6982)) as CardError.ProfileDefined).name)
        assertEquals("CATCH_ALL", (table.error(StatusWord(0x6F00)) as CardError.ProfileDefined).name)
        assertNull("even a catch-all does not catch success", table.error(StatusWord.success))
    }

    @Test
    fun anExactWrongPinEntryStillReportsARetryCounter() {
        // A profile that maps an EXACT status word to wrongPin leaves no
        // wildcard nibble to read, so the counter comes from the low nibble of
        // SW2 — which is where a card that reports one puts it.
        // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
        val table = table("63C4" to known(StatusWordMapping.KnownError.wrongPin))
        assertEquals(4, (table.error(StatusWord(0x63C4)) as CardError.WrongPin).attemptsLeft)
    }
}
