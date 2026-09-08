/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.profile.JSONValue
import io.github.steliyanh.eidkit.profile.ProfileError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE PARSER'S INPUT IS HOSTILE BY ASSUMPTION.
 *
 * A profile is supplied by the host application and can redirect which file a
 * certificate is read from, so war-council.yaml says to treat it as code. This
 * library also owns the parser — `eidkit-core` may not import `android.*`, so
 * `org.json` is unavailable and the JDK ships none — which means nobody else's
 * hardening applies to it.
 *
 * The array-nesting bound is already pinned in `ProfileLoaderTest`. What is here
 * is the three shapes that were NOT covered and each of which is a different
 * failure mode:
 *
 *  * **lone surrogates**, where the danger is not a crash but a silent one — a
 *    parser that "repairs" them changes a string the host wrote;
 *  * **OBJECT nesting**, which recurses through a different function than array
 *    nesting and would overflow the stack independently of it;
 *  * **numbers at the `Int` boundary**, where a JSON number is a double and the
 *    conversion has to refuse rather than truncate.
 *
 * NO LITERAL NUMBER IS WRITTEN HERE. The boundaries are taken from `Int` itself,
 * so the test cannot disagree with the type it is about.
 */
class JSONParserFuzzTest {

    private fun parse(text: String): JSONValue = JSONValue.parse(text)

    private fun refusing(text: String): ProfileError.NotValidJSON = try {
        parse(text)
        throw AssertionError("the parser accepted a document it must refuse")
    } catch (expected: ProfileError.NotValidJSON) {
        expected
    }

    /** A `\u` escape written from a code point, so no escape is typed out. */
    private fun escaped(codePoint: Int): String = "\\u%04X".format(codePoint)

    // ── Lone surrogates ───────────────────────────────────────────────────

    /**
     * A LONE SURROGATE IS PRESERVED, NOT REPAIRED AND NOT REFUSED.
     *
     * ECMA-404 permits any `\u` escape, paired or not, and a `String` on this
     * platform is a sequence of UTF-16 code units that can hold one. **The
     * hazard is not a crash — it is a parser that quietly substitutes the
     * replacement character**, because a profile whose card name silently
     * changed shape would compare unequal to itself across a round trip and
     * nothing would say why. This pins the behaviour so it cannot drift, and it
     * is the same behaviour the twin's decoder has.
     */
    @Test
    fun aLoneSurrogateIsPreservedRatherThanRepaired() {
        for (codePoint in listOf(Character.MIN_HIGH_SURROGATE, Character.MIN_LOW_SURROGATE)) {
            val parsed = parse("\"${escaped(codePoint.code)}\"")
            val value = checkNotNull(parsed.stringValue)
            assertEquals("one code unit, not a replacement sequence", 1, value.length)
            assertEquals(codePoint, value[0])
            assertTrue("and it is still a surrogate", Character.isSurrogate(value[0]))
        }
    }

    /** A well-formed pair still composes into the one code point it names. */
    @Test
    fun aWellFormedSurrogatePairComposes() {
        val high = Character.MIN_HIGH_SURROGATE
        val low = Character.MIN_LOW_SURROGATE
        val value = checkNotNull(parse("\"${escaped(high.code)}${escaped(low.code)}\"").stringValue)
        assertEquals(2, value.length)
        assertEquals(
            "the pair is the supplementary code point it encodes",
            Character.toCodePoint(high, low),
            value.codePointAt(0),
        )
    }

    /** A `\u` escape running off the end of the input is refused, not indexed past. */
    @Test
    fun aTruncatedUnicodeEscapeIsRefused() {
        for (truncated in listOf("\"\\u", "\"\\u0", "\"\\u00", "\"\\u123")) {
            assertTrue(refusing(truncated).message.orEmpty().isNotEmpty())
        }
    }

    /** Four characters that are not hexadecimal digits are refused. */
    @Test
    fun aUnicodeEscapeThatIsNotHexadecimalIsRefused() {
        assertTrue(refusing("\"\\uwxyz\"").message.orEmpty().contains("hexadecimal"))
    }

    // ── Nesting, through the OTHER recursive function ─────────────────────

    /**
     * DEEP **OBJECT** NESTING IS REFUSED RATHER THAN OVERFLOWING THE STACK.
     *
     * `ProfileLoaderTest` pins the same property for arrays. They are different
     * functions: a bound that guarded one and not the other would leave a
     * `StackOverflowError` — an `Error`, which a host catching `ProfileError`
     * never sees, on a file somebody supplied — reachable through the other.
     */
    @Test
    fun aDeeplyNestedObjectIsRefusedRatherThanOverflowingTheStack() {
        val depth = JSON_MAXIMUM_DEPTH * OVERSHOOT
        val document = "{\"a\":".repeat(depth) + "1" + "}".repeat(depth)
        assertTrue(refusing(document).message.orEmpty().contains("deep"))
    }

    /** And so is a document that alternates the two, which neither bound sees alone. */
    @Test
    fun alternatingObjectAndArrayNestingIsRefusedToo() {
        val pairs = JSON_MAXIMUM_DEPTH * OVERSHOOT / 2
        val document = "{\"a\":[".repeat(pairs) + "1" + "]}".repeat(pairs)
        assertTrue(refusing(document).message.orEmpty().contains("deep"))
    }

    /** A document just inside the bound is still accepted, so the bound is a bound. */
    @Test
    fun nestingJustInsideTheBoundIsAccepted() {
        // The value at the bottom is itself a level, so the wrappers stop one
        // short of the limit.
        val depth = JSON_MAXIMUM_DEPTH - 1
        val document = "{\"a\":".repeat(depth) + "1" + "}".repeat(depth)
        assertTrue("a document at the boundary parses", parse(document).objectValue != null)
    }

    // ── Numbers at the Int boundary ───────────────────────────────────────

    /**
     * THE TWO ENDS OF `Int` SURVIVE, AND THE FIRST VALUE PAST EACH DOES NOT
     * BECOME A DIFFERENT NUMBER.
     *
     * A JSON number is a double here, as it is on the twin. A conversion that
     * used `toInt()` on the double would clamp — `Int.MAX_VALUE + 1` would come
     * back AS `Int.MAX_VALUE`, and a profile asking for one more octet than the
     * type can hold would silently get a different length. It answers null
     * instead, and the loader turns null into a typed `WrongType`.
     */
    @Test
    fun theIntBoundariesSurviveAndTheValuesPastThemAreRefused() {
        assertEquals(Int.MAX_VALUE, parse(Int.MAX_VALUE.toString()).intValue)
        assertEquals(Int.MIN_VALUE, parse(Int.MIN_VALUE.toString()).intValue)

        val pastTheTop = Int.MAX_VALUE.toLong() + 1
        val pastTheBottom = Int.MIN_VALUE.toLong() - 1
        assertNull("one past the top is not an integer here", parse(pastTheTop.toString()).intValue)
        assertNull("nor is one past the bottom", parse(pastTheBottom.toString()).intValue)
    }

    /** A number with a fractional part is not an integer, and is not truncated to one. */
    @Test
    fun aFractionalNumberIsNotAnInteger() {
        assertNull(parse("1.5").intValue)
        assertNull(parse("-0.5").intValue)
        // A fraction that happens to be whole IS one: 1.0 is the number one.
        assertEquals(1, parse("1.0").intValue)
    }

    /** An exponent no double can hold is refused at the parse, not stored as infinity. */
    @Test
    fun anUnrepresentableExponentIsRefused() {
        assertTrue(refusing("1e400").message.orEmpty().contains("finite"))
        assertTrue(refusing("-1e400").message.orEmpty().contains("finite"))
    }

    /** A number that is a bare sign, or a bare exponent, is not a number. */
    @Test
    fun anIncompleteNumberIsRefused() {
        for (text in listOf("-", "1e", "1e+", "1.", "-.5")) {
            assertTrue(text, refusing(text).message.orEmpty().isNotEmpty())
        }
    }

    /**
     * A LARGE NUMBER THAT IS STILL A DOUBLE IS ACCEPTED AS A NUMBER AND REFUSED
     * AS AN INTEGER, which is the distinction the loader depends on: it means a
     * profile can carry a number the parser understands and be told exactly
     * which FIELD could not take it.
     */
    @Test
    fun aLargeNumberParsesAndThenFailsAsAnInteger() {
        val large = Long.MAX_VALUE.toString()
        val parsed = parse(large)
        assertTrue("it is a number", parsed !is JSONValue.Null)
        assertNull("and it is not an Int", parsed.intValue)
    }

    private companion object {
        /**
         * The parser's nesting bound, restated so the boundary test can name it.
         * It is `private` on the parser, deliberately, so this is the one place
         * the two have to agree — and a test just inside it fails loudly if the
         * bound moves without this moving with it.
         */
        const val JSON_MAXIMUM_DEPTH = 64

        /**
         * How far past the bound the overflow tests go. Deep enough that an
         * unbounded recursive parser would exhaust the stack rather than merely
         * be slow, which is the failure being ruled out.
         */
        const val OVERSHOOT = 100
    }
}
