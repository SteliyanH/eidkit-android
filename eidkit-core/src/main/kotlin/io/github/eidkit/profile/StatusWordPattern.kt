/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.profile

import io.github.eidkit.core.CardError
import io.github.eidkit.core.StatusWord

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

    public fun matches(statusWord: StatusWord): Boolean = TODO("Wave 2 — pattern matching lands with the loader")

    /** The value of the wildcard nibble, when the pattern has exactly one. */
    public fun wildcardNibble(statusWord: StatusWord): Int? = TODO("Wave 2 — pattern matching lands with the loader")

    override fun toString(): String = pattern

    override fun equals(other: Any?): Boolean = other is StatusWordPattern && other.pattern == pattern

    override fun hashCode(): Int = pattern.hashCode()

    public companion object {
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
    private val entries: List<Pair<StatusWordPattern, StatusWordMapping>> =
        TODO("Wave 2 — table assembly lands with the loader")

    /** Maps a status word to a typed error, or null when it means success. */
    public fun error(statusWord: StatusWord): CardError? = TODO("Wave 2 — table lookup lands with the loader")

    public companion object {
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
