/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

/**
 * A minimal JSON tree, and the parser that produces one.
 *
 * INTERNAL ON BOTH PLATFORMS, AND NEVER API (docs/API-NAMES.md §4). It has no
 * mirrored name to keep because nothing outside this package may see it.
 *
 * ## Why a tree, and not a deserialiser
 *
 * The profile is decoded into this before any model type is built, for one
 * reason that decides the whole design: **a deserialiser cannot see a key it
 * does not know about.** `Codable` on iOS and every reflective JSON binder on
 * this platform silently drop an unrecognised field, which makes "an unknown
 * field is a hard failure" impossible to implement over them — and that rule is
 * the loader's whole contract, because a profile with a misspelled key is a
 * profile whose author believes something is configured that is not. Walking an
 * explicit tree makes the check trivial.
 *
 * ## Why the parser is written here rather than taken from a library
 *
 * `eidkit-core` is a plain Kotlin/JVM module: it may not import `android.*`, so
 * Android's bundled `org.json` is not available to it, and the JDK ships no JSON
 * parser. The alternative was a new runtime dependency on every consumer of this
 * library for about a hundred lines of well-specified parsing. That trade was
 * refused. The parser is strict, non-recursive in its input size beyond a stated
 * depth limit, and reports every failure as [ProfileError.NotValidJSON].
 *
 * THE INPUT IS HOSTILE BY ASSUMPTION. A profile is supplied by the host
 * application, and a profile that can redirect which file a certificate is read
 * from is security-relevant, and is treated as code. So the
 * parser has a nesting bound, rejects trailing content, rejects duplicate keys
 * and never indexes past the end of its input.
 */
internal sealed class JSONValue {
    data class Obj(val members: Map<String, JSONValue>) : JSONValue()

    data class Arr(val elements: List<JSONValue>) : JSONValue()

    data class Str(val value: String) : JSONValue()

    data class Num(val value: Double) : JSONValue()

    data class Bool(val value: Boolean) : JSONValue()

    data object Null : JSONValue()

    val objectValue: Map<String, JSONValue>? get() = (this as? Obj)?.members

    val arrayValue: List<JSONValue>? get() = (this as? Arr)?.elements

    val stringValue: String? get() = (this as? Str)?.value

    val boolValue: Boolean? get() = (this as? Bool)?.value

    /**
     * The value as an integer, or null when it is not a whole number.
     *
     * A JSON number is a double, and a profile that writes `1.5` where a length
     * belongs has made a mistake worth reporting rather than truncating.
     */
    val intValue: Int?
        get() {
            val number = (this as? Num)?.value ?: return null
            if (number != Math.floor(number) || number.isInfinite()) return null
            if (number < Int.MIN_VALUE.toDouble() || number > Int.MAX_VALUE.toDouble()) return null
            return number.toInt()
        }

    companion object {
        /** @throws ProfileError.NotValidJSON for anything that is not one JSON document. */
        fun parse(text: String): JSONValue = JSONParser(text).parseDocument()
    }
}

/**
 * A strict JSON reader.
 *
 * Accepts exactly RFC 8259: no comments, no trailing commas, no unquoted keys,
 * no single quotes, no `NaN`. Everything it refuses, it refuses with the offset
 * at which it gave up, because the author of a broken profile needs to know
 * which character to look at.
 */
private class JSONParser(private val text: String) {
    private var index = 0
    private var depth = 0

    fun parseDocument(): JSONValue {
        skipWhitespace()
        val value = parseValue()
        skipWhitespace()
        if (index != text.length) {
            // Trailing content is not a document. Two JSON objects concatenated
            // is the shape of a file that was appended to rather than replaced.
            fail("unexpected content after the end of the document")
        }
        return value
    }

    private fun parseValue(): JSONValue {
        if (depth >= MAXIMUM_DEPTH) {
            fail("nested more than $MAXIMUM_DEPTH deep")
        }
        return when (val character = peek()) {
            '{' -> parseObject()
            '[' -> parseArray()
            '"' -> JSONValue.Str(parseString())
            't' -> JSONValue.Bool(literal("true", true))
            'f' -> JSONValue.Bool(literal("false", false))
            'n' -> literal("null", JSONValue.Null)
            else ->
                if (character == '-' || character in '0'..'9') {
                    parseNumber()
                } else {
                    fail("'$character' does not begin a JSON value")
                }
        }
    }

    private fun parseObject(): JSONValue {
        expect('{')
        depth += 1
        val members = LinkedHashMap<String, JSONValue>()
        skipWhitespace()
        if (peek() == '}') {
            index += 1
            depth -= 1
            return JSONValue.Obj(members)
        }
        while (true) {
            skipWhitespace()
            val key = parseString()
            // A DUPLICATE KEY IS REFUSED, NOT RESOLVED. "Last one wins" and
            // "first one wins" are both defensible and parsers disagree, which
            // means a profile with a repeated key does one thing here and
            // another in whatever tool its author validated it with.
            if (members.containsKey(key)) {
                fail("the key \"$key\" appears twice in one object")
            }
            skipWhitespace()
            expect(':')
            skipWhitespace()
            members[key] = parseValue()
            skipWhitespace()
            when (peek()) {
                ',' -> index += 1
                '}' -> {
                    index += 1
                    depth -= 1
                    return JSONValue.Obj(members)
                }
                else -> fail("expected ',' or '}' in an object")
            }
        }
    }

    private fun parseArray(): JSONValue {
        expect('[')
        depth += 1
        val elements = mutableListOf<JSONValue>()
        skipWhitespace()
        if (peek() == ']') {
            index += 1
            depth -= 1
            return JSONValue.Arr(elements)
        }
        while (true) {
            skipWhitespace()
            elements.add(parseValue())
            skipWhitespace()
            when (peek()) {
                ',' -> index += 1
                ']' -> {
                    index += 1
                    depth -= 1
                    return JSONValue.Arr(elements)
                }
                else -> fail("expected ',' or ']' in an array")
            }
        }
    }

    private fun parseString(): String {
        expect('"')
        val builder = StringBuilder()
        while (true) {
            val character = peek()
            index += 1
            when (character) {
                '"' -> return builder.toString()
                '\\' -> builder.append(parseEscape())
                else ->
                    if (character < ' ') {
                        fail("a raw control character is not allowed inside a string")
                    } else {
                        builder.append(character)
                    }
            }
        }
    }

    private fun parseEscape(): Char {
        val escape = peek()
        index += 1
        return when (escape) {
            '"' -> '"'
            '\\' -> '\\'
            '/' -> '/'
            'b' -> '\b'
            'f' -> '\u000C'
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'u' -> parseUnicodeEscape()
            else -> fail("\\$escape is not a JSON escape")
        }
    }

    private fun parseUnicodeEscape(): Char {
        if (index + UNICODE_ESCAPE_DIGITS > text.length) {
            fail("a \\u escape ran off the end of the input")
        }
        val digits = text.substring(index, index + UNICODE_ESCAPE_DIGITS)
        val code = digits.toIntOrNull(radix = 16) ?: fail("\\u$digits is not four hexadecimal digits")
        index += UNICODE_ESCAPE_DIGITS
        return code.toChar()
    }

    private fun parseNumber(): JSONValue {
        val start = index
        if (peek() == '-') index += 1
        consumeDigits()
        if (index < text.length && text[index] == '.') {
            index += 1
            consumeDigits()
        }
        if (index < text.length && (text[index] == 'e' || text[index] == 'E')) {
            index += 1
            if (index < text.length && (text[index] == '+' || text[index] == '-')) index += 1
            consumeDigits()
        }
        val literal = text.substring(start, index)
        val value = literal.toDoubleOrNull() ?: fail("'$literal' is not a number")
        if (value.isNaN() || value.isInfinite()) {
            fail("'$literal' is not a finite number")
        }
        return JSONValue.Num(value)
    }

    private fun consumeDigits() {
        val start = index
        while (index < text.length && text[index] in '0'..'9') {
            index += 1
        }
        if (index == start) {
            fail("expected a digit")
        }
    }

    private fun <T> literal(word: String, value: T): T {
        if (!text.startsWith(word, index)) {
            fail("expected '$word'")
        }
        index += word.length
        return value
    }

    private fun skipWhitespace() {
        while (index < text.length && text[index] in WHITESPACE) {
            index += 1
        }
    }

    private fun expect(character: Char) {
        if (peek() != character) {
            fail("expected '$character'")
        }
        index += 1
    }

    /** @throws ProfileError.NotValidJSON at the end of the input, rather than indexing past it. */
    private fun peek(): Char {
        if (index >= text.length) {
            fail("the document ended while more input was expected")
        }
        return text[index]
    }

    private fun fail(reason: String): Nothing = throw ProfileError.NotValidJSON("$reason (at offset $index)")

    private companion object {
        /**
         * The deepest nesting this parser will follow.
         *
         * A recursive-descent parser on unbounded input is a stack overflow the
         * host cannot catch: `StackOverflowError` is an `Error`, so a `catch`
         * on `ProfileError` will not see it and the process dies on a file
         * somebody supplied. A real profile nests about five deep.
         */
        const val MAXIMUM_DEPTH = 64
        const val UNICODE_ESCAPE_DIGITS = 4
        val WHITESPACE = charArrayOf(' ', '\t', '\n', '\r').concatToString()
    }
}

/**
 * A cursor into a decoded profile that reports every failure with a JSON path.
 *
 * Every accessor either produces a value or throws a [ProfileError] naming the
 * exact field, so the author of a bad profile is told which line to fix rather
 * than that "the profile is invalid".
 */
internal class JSONCursor(val value: JSONValue, val path: String = "") {

    private fun child(key: String): String = if (path.isEmpty()) key else "$path.$key"

    private val displayPath: String get() = path.ifEmpty { "<root>" }

    /**
     * Rejects any key the schema does not define at this level.
     *
     * UNKNOWN FIELDS ARE A HARD FAILURE AND NOT A WARNING. Keys are sorted
     * before the check so that a profile with two unknown fields always names
     * the same one first — a loader whose error message depends on hash order
     * is a loader whose failures cannot be tested.
     */
    fun requireOnly(allowed: Set<String>) {
        val members = objectMembers()
        for (key in members.keys.sorted()) {
            if (key !in allowed) {
                throw ProfileError.UnknownField(child(key))
            }
        }
    }

    fun objectMembers(): Map<String, JSONValue> =
        value.objectValue ?: throw ProfileError.WrongType(displayPath, "an object")

    /** @throws ProfileError.MissingRequiredField when the key is absent. */
    fun cursor(key: String): JSONCursor {
        val member = objectMembers()[key] ?: throw ProfileError.MissingRequiredField(child(key))
        return JSONCursor(member, child(key))
    }

    /** Null when the key is ABSENT. Never null for a key that is present. */
    fun optionalCursor(key: String): JSONCursor? {
        val member = objectMembers()[key] ?: return null
        return JSONCursor(member, child(key))
    }

    fun string(): String = value.stringValue ?: throw ProfileError.WrongType(displayPath, "a string")

    /** True when the value is a string, for the few fields that accept a word OR a number. */
    fun isString(): Boolean = value.stringValue != null

    fun int(): Int = value.intValue ?: throw ProfileError.WrongType(displayPath, "an integer")

    /**
     * The value as a boolean.
     *
     * ABSENT AND MISTYPED ARE DIFFERENT ANSWERS, AND CONFLATING THEM WAS A REAL
     * DEFECT. See [optionalBool].
     */
    fun bool(): Boolean = value.boolValue ?: throw ProfileError.WrongType(displayPath, "a boolean")

    fun array(): List<JSONCursor> {
        val elements = value.arrayValue ?: throw ProfileError.WrongType(displayPath, "an array")
        return elements.mapIndexed { index, element -> JSONCursor(element, "$path[$index]") }
    }

    fun stringArray(): List<String> = array().map { it.string() }

    fun optionalString(key: String): String? = optionalCursor(key)?.string()

    fun optionalInt(key: String): Int? = optionalCursor(key)?.int()

    fun optionalStringArray(key: String): List<String>? = optionalCursor(key)?.stringArray()

    fun optionalHexByte(key: String): Byte? = optionalCursor(key)?.hexByte()

    /**
     * The value at [key] as a boolean, or null when the key is ABSENT.
     *
     * A PRESENT VALUE OF THE WRONG TYPE THROWS. It used to return null for both
     * cases, and the loader turns null into `false` — so a profile written with
     * `"wholeFile": "true"` was accepted, silently, as `wholeFile: false`, and
     * the file was then read in chunks by an author who believed they had asked
     * for one extended-length read. The loader is strict at load by contract;
     * leniency here contradicted it. The fix shipped on the twin without a test,
     * and the test is now the point.
     */
    fun optionalBool(key: String): Boolean? = optionalCursor(key)?.bool()

    /** Maps every member of an object, giving each its own cursor. */
    fun <T> mapObject(transform: (String, JSONCursor) -> T): Map<String, T> {
        val result = LinkedHashMap<String, T>()
        for ((key, member) in objectMembers()) {
            result[key] = transform(key, JSONCursor(member, child(key)))
        }
        return result
    }

    /**
     * Parses an even-length hexadecimal byte string.
     *
     * spec-cite the two-character grouping is the notation ISO 7816-4 uses for
     * every identifier and parameter it prints; the example in this comment,
     * `A1B2`, is invented and belongs to no card.
     */
    fun hexBytes(): ByteArray {
        val encoded = string()
        if (encoded.isEmpty() || encoded.length % 2 != 0) {
            throw ProfileError.InvalidValue(displayPath, "expected an even-length hexadecimal string")
        }
        val bytes = ByteArray(encoded.length / 2)
        for (position in bytes.indices) {
            val pair = encoded.substring(position * 2, position * 2 + 2)
            val parsed = pair.toIntOrNull(radix = 16)
                ?: throw ProfileError.InvalidValue(displayPath, "'$encoded' is not hexadecimal")
            bytes[position] = parsed.toByte()
        }
        return bytes
    }

    /** Parses a single hexadecimal byte. */
    fun hexByte(): Byte {
        val bytes = hexBytes()
        if (bytes.size != 1) {
            throw ProfileError.InvalidValue(displayPath, "expected exactly one hexadecimal byte")
        }
        return bytes[0]
    }
}
