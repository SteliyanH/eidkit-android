/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.StatusWord

/**
 * A four-character status-word pattern, where `?` is a wildcard nibble.
 *
 * Construct with [parse], which returns null for anything that is not four
 * characters of hex or `?`.
 *
 * THREAD SAFETY: safe to publish. One `val` String.
 */
public class StatusWordPattern private constructor(public val pattern: String) {

    /** More specific patterns outrank less specific ones. */
    public val specificity: Int get() = pattern.count { it != '?' }

    /**
     * True when every FIXED nibble of the pattern equals the corresponding
     * nibble of [statusWord]. A `?` matches anything.
     *
     * Compared against the same four-character upper-case rendering
     * [StatusWord.hexString] produces, so the two sides can never disagree
     * about case or about leading zeros.
     */
    public fun matches(statusWord: StatusWord): Boolean {
        val actual = statusWord.hexString
        return pattern.indices.all { index -> pattern[index] == '?' || pattern[index] == actual[index] }
    }

    /**
     * The value of the last nibble of [statusWord], when this pattern leaves
     * that nibble open. Null when it does not.
     *
     * This is how a retry counter is recovered from a family of status words
     * rather than being enumerated one entry at a time. The library does not
     * know WHICH families a card uses; the pattern in the profile says so, and
     * the ISO default table names the one the standard itself defines.
     */
    public fun wildcardNibble(statusWord: StatusWord): Int? {
        if (pattern[LAST_NIBBLE_INDEX] != '?') {
            return null
        }
        return statusWord.sw2.toInt() and LOW_NIBBLE_MASK
    }

    override fun toString(): String = pattern

    override fun equals(other: Any?): Boolean = other is StatusWordPattern && other.pattern == pattern

    override fun hashCode(): Int = pattern.hashCode()

    public companion object {
        /** A status word is four nibbles, so the wildcard one is the fourth. */
        private const val LAST_NIBBLE_INDEX = 3
        private const val LOW_NIBBLE_MASK = 0x0F

        public fun parse(pattern: String): StatusWordPattern? {
            if (pattern.length != 4) return null
            if (!pattern.all { it == '?' || it.isDigit() || it.uppercaseChar() in 'A'..'F' }) return null
            return StatusWordPattern(pattern.uppercase())
        }
    }
}

/**
 * What a profile says a status word means.
 *
 * WIRE FORMAT for the mapping values: `wrongPin`, `authenticationMethodBlocked`,
 * `conditionsOfUseNotSatisfied`, `securityStatusNotSatisfied`, `fileNotFound`,
 * `verificationFailed`, `custom`.
 */
public sealed class StatusWordMapping {
    public data class Known(public val error: KnownError) : StatusWordMapping()

    /** A meaning this library has no name for. Surfaces as `CardError.ProfileDefined`. */
    public data class Custom(public val name: String) : StatusWordMapping()

    public enum class KnownError(public val wireValue: String) {
        wrongPin("wrongPin"),
        authenticationMethodBlocked("authenticationMethodBlocked"),
        conditionsOfUseNotSatisfied("conditionsOfUseNotSatisfied"),
        securityStatusNotSatisfied("securityStatusNotSatisfied"),
        fileNotFound("fileNotFound"),
        verificationFailed("verificationFailed"),
        ;

        public companion object {
            public fun fromWireValue(value: String): KnownError? = entries.firstOrNull { it.wireValue == value }
        }
    }
}

/**
 * Maps status words to typed errors: the profile's entries first, the generic
 * ISO 7816-4 meanings behind them.
 *
 * THIS IS WHERE `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 ROW 7 IS SETTLED. The
 * predecessors both had a `decodeError()`; the Android one returned a String and
 * the caller string-matched it, and the iOS one compared
 * `errMsg == "Security status not satisfied"`. String comparison as control
 * flow, against a table that also existed on the other platform and returned
 * different strings. **No code on either platform may branch on an error's
 * message text.**
 *
 * THREAD SAFETY: safe to publish. One read-only list.
 */
public class StatusWordTable internal constructor(
    profileEntries: List<Pair<StatusWordPattern, StatusWordMapping>>,
    includeISODefaults: Boolean = true,
) {
    /**
     * The profile's entries, then the ISO defaults it did not already override,
     * most specific first.
     *
     * `includeISODefaults = false` BUILDS A TABLE THAT KNOWS ONLY WHAT IT WAS
     * GIVEN, AND THAT IS THE POINT OF THE FLAG. The step-local override table a
     * step's `onSw` produces is consulted BEFORE the profile's table. If it
     * merged the ISO defaults in as well, then a step that overrides one status
     * word would answer for EVERY other status word too — out of the generic
     * ISO meanings — and the profile's own table, which is supposed to outrank
     * ISO, would never be reached for any of them. One override would silently
     * invert the precedence for everything it did not mention. The twin shipped
     * exactly that and a review caught it; the order is step-local, then
     * profile, then ISO, and it is pinned by a test rather than by this comment.
     */
    private val entries: List<Pair<StatusWordPattern, StatusWordMapping>> = buildList {
        addAll(profileEntries)
        if (includeISODefaults) {
            val overridden = profileEntries.mapTo(mutableSetOf()) { it.first.pattern }
            for ((raw, mapping) in isoDefaults) {
                val parsed = StatusWordPattern.parse(raw) ?: continue
                if (parsed.pattern !in overridden) {
                    add(parsed to mapping)
                }
            }
        }
    }
        // Most specific first, so an exact entry beats a wildcard one. The sort
        // is STABLE, so among patterns of equal specificity a profile entry
        // still precedes the ISO default it sits beside.
        .sortedByDescending { it.first.specificity }

    /**
     * Maps a status word to a typed error, or null when it means success.
     *
     * AN UNMAPPED STATUS WORD SURFACES AS ITSELF, never as a sentence and never
     * as "unknown". The caller receives the two bytes inside
     * [CardError.UnexpectedStatusWord] and can decide; nothing anywhere has to
     * read an error's message to work out what happened.
     */
    public fun error(statusWord: StatusWord): CardError? {
        if (statusWord.isSuccess) {
            return null
        }
        val match = entries.firstOrNull { it.first.matches(statusWord) }
            ?: return CardError.UnexpectedStatusWord(statusWord)

        return when (val mapping = match.second) {
            is StatusWordMapping.Custom -> CardError.ProfileDefined(mapping.name, statusWord)
            is StatusWordMapping.Known -> when (mapping.error) {
                StatusWordMapping.KnownError.wrongPin ->
                    // The retry counter is the pattern's open nibble. A profile
                    // that maps an EXACT status word to wrongPin has no open
                    // nibble to read, so the low nibble of SW2 is used, which is
                    // where every card that reports a counter puts it.
                    CardError.WrongPin(
                        match.first.wildcardNibble(statusWord) ?: (statusWord.sw2.toInt() and LOW_NIBBLE_MASK),
                    )
                StatusWordMapping.KnownError.authenticationMethodBlocked -> CardError.AuthenticationMethodBlocked
                StatusWordMapping.KnownError.conditionsOfUseNotSatisfied -> CardError.ConditionsOfUseNotSatisfied
                StatusWordMapping.KnownError.securityStatusNotSatisfied -> CardError.SecurityStatusNotSatisfied
                StatusWordMapping.KnownError.fileNotFound -> CardError.FileNotFound
                StatusWordMapping.KnownError.verificationFailed -> CardError.VerificationFailed
            }
        }
    }

    public companion object {
        /** The low nibble of SW2, which is where a retry counter is carried. */
        private const val LOW_NIBBLE_MASK = 0x0F

        /**
         * The generic ISO 7816-4 meanings, used where the profile says nothing.
         *
         * NOTE WHAT IS NOT HERE: any reinterpretation of a status word for a
         * particular card. This table carries only the meanings ISO 7816-4
         * itself assigns. A card that reads a status word more narrowly than the
         * standard does says so in ITS OWN PROFILE, which overrides an entry
         * below by listing the same pattern. That override is the single
         * strongest argument for this whole design, and it is precisely the kind
         * of knowledge this repository must not contain.
         */
        // spec-cite ISO 7816-4 §5.1.3, table 6 — generic status words with a
        // meaning the standard itself assigns. No card reinterprets anything
        // here; a card that does says so in its own profile.
        public val isoDefaults: List<Pair<String, StatusWordMapping>> = listOf(
            "63C?" to StatusWordMapping.Known(StatusWordMapping.KnownError.wrongPin),
            "6300" to StatusWordMapping.Known(StatusWordMapping.KnownError.verificationFailed),
            // spec-cite ISO 7816-4 §5.1.3 table 6 — generic, and no card reinterprets them here.
            "6982" to StatusWordMapping.Known(StatusWordMapping.KnownError.securityStatusNotSatisfied),
            "6983" to StatusWordMapping.Known(StatusWordMapping.KnownError.authenticationMethodBlocked),
            "6985" to StatusWordMapping.Known(StatusWordMapping.KnownError.conditionsOfUseNotSatisfied),
            // spec-cite ISO 7816-4 §5.1.3 table 6
            "6A82" to StatusWordMapping.Known(StatusWordMapping.KnownError.fileNotFound),
        )
    }
}
