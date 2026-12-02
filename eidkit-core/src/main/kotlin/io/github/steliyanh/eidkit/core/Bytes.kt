/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

/**
 * The byte, padding and BER-TLV arithmetic secure messaging and PACE are
 * defined over.
 *
 * WRITTEN FROM THE STANDARDS, NOT TRANSCRIBED. Every function below names the
 * clause it performs, and each is checked by the known-answer corpus through the
 * primitives that call it — `pad` by the ICAO Appendix D transcript, the BER
 * length codec by every protected command in it.
 *
 * ## INTERNAL, DELIBERATELY, WHERE THE iOS TWIN IS PUBLIC
 *
 * The iOS package makes these `public` because its own file layout put them in a
 * shared `Core` module before the surface was written down. `docs/API-NAMES.md`
 * does not list them, and `explicitApi()` on this module means anything public
 * becomes part of a contract the other platform would have to carry. **The NAMES
 * are identical so a reviewer reading both sides finds the same function; only
 * the visibility differs**, and a narrower surface is not a divergence worth an
 * entry in the contract.
 *
 * ## BYTEARRAY IS MUTABLE AND [UInt8] IS NOT
 *
 * This is the difference the platform pays for at every boundary
 * (docs/API-NAMES.md §1.1). Swift's `[UInt8]` is a value type that copies
 * itself; a `ByteArray` is a reference a caller can still write into after
 * handing it over. Every function here that keeps or returns an array copies it.
 * `ThreadSafetyContractTest.byteArraysAreCopiedInAndOut` pins the same rule one
 * layer up.
 */

/**
 * ISO/IEC 7816-4 padding method 2: append the marker, then fill with zeroes to
 * the block boundary.
 *
 * spec-cite ISO/IEC 7816-4 10.2.4 padding method 2 — the marker byte 0x80 and
 * the 0x00 fill are the standard's, and are identical for every card in the
 * world.
 *
 * The padding is ALWAYS applied, even when the input is already a whole number
 * of blocks: method 2 is unambiguous precisely because the marker is always
 * present, and an implementation that skipped it for aligned input would make
 * `unpad` unable to tell data from padding.
 */
internal fun pad(toPad: ByteArray, blockSize: Int): ByteArray {
    // spec-cite ISO/IEC 7816-4 10.2.4 padding method 2 — 0x80 then 0x00.
    val marker: Byte = 0x80.toByte()
    val padded = ByteArray(((toPad.size + 1 + blockSize - 1) / blockSize) * blockSize)
    toPad.copyInto(padded)
    padded[toPad.size] = marker
    return padded
}

/**
 * Removes ISO/IEC 7816-4 padding method 2.
 *
 * spec-cite ISO/IEC 7816-4 10.2.4 padding method 2 — the last non-zero octet is
 * the marker; everything before it is data.
 *
 * THE SOURCE THIS REPLACES WALKED BACKWARDS WITH NO LOWER BOUND and ran off the
 * front of an all-zero buffer. That buffer is DECRYPTED CARD DATA, so the crash
 * was remotely triggerable. It throws now.
 *
 * A block whose last non-zero octet is not the marker is returned unchanged,
 * which is what the twin does: some cards return unpadded data inside a padded
 * cryptogram and the caller's own length checks catch a genuinely wrong answer.
 *
 * @throws CardError.MalformedResponse when the block carries no data at all.
 */
internal fun unpad(toUnpad: ByteArray): ByteArray {
    var index = toUnpad.size - 1
    while (index >= 0 && toUnpad[index] == ZERO_BYTE) {
        index -= 1
    }
    if (index < 0) {
        throw CardError.MalformedResponse("padded block contains no data")
    }
    // spec-cite ISO/IEC 7816-4 10.2.4 padding method 2 — the marker byte.
    if (toUnpad[index] == 0x80.toByte()) {
        return toUnpad.copyOfRange(0, index)
    }
    return toUnpad.copyOf()
}

/**
 * The single BER object [data] starts with, cut at the length it declares, when
 * nothing but zero octets follows it; null when [data] is not shaped that way.
 *
 * WHY A WHOLE-FILE READ ASKS THIS FIRST. A card pads a whole-file READ BINARY
 * with zeroes, and [trimEnd] takes them off, but it cannot tell padding from
 * the file's own last octets. A certificate whose signature happens to end in
 * a zero — about one in 256 — came back shorter than the card stored it and no
 * longer parsed. An object that says how long it is needs no guessing.
 *
 * A leading zero octet is never an object here: tag zero is BER's
 * end-of-contents marker, and an all-zero answer is an empty file. Nor is an
 * object with no content: a file holding the single octet `X` would otherwise
 * read as "tag X, length zero" and keep a padding octet as its length.
 */
internal fun leadingEncodedObject(data: ByteArray): ByteArray? {
    if (data.isEmpty() || data[0] == ZERO_BYTE) return null
    // spec-cite ISO/IEC 8825-1 (BER) 8.1.2.4 — a first octet whose low five
    // bits are all set begins a high-tag-number form, continued while bit 8 of
    // each following octet is set.
    var index = 1
    if ((data[0].toInt() and HIGH_TAG_NUMBER_FORM) == HIGH_TAG_NUMBER_FORM) {
        while (index < data.size && (data[index].toInt() and LONG_FORM_FLAG) != 0) index += 1
        index += 1
    }
    if (index >= data.size) return null
    val (length, lengthFieldSize) = try {
        asn1Length(data, index)
    } catch (_: CardError) {
        return null
    }
    if (length == 0) return null
    val end = index + lengthFieldSize + length
    if (end > data.size) return null
    for (position in end until data.size) {
        if (data[position] != ZERO_BYTE) return null
    }
    return data.copyOfRange(0, end)
}

/**
 * The array with its trailing zero octets removed, or empty when it is all
 * zeroes.
 *
 * Mirrors the twin's `trimEnd`. A card answering a whole-file READ BINARY pads
 * the response out to the length that was asked for, so the padding has to come
 * off before the bytes are a file. It is NOT ISO/IEC 7816-4 padding method 2 and
 * must not be confused with [unpad]: there is no marker octet here, only zeroes
 * a card added to fill a response.
 *
 * A COPY, ALWAYS, because a `ByteArray` is a reference the caller still holds.
 */
internal fun ByteArray.trimEnd(): ByteArray {
    var end = size
    while (end > 0 && this[end - 1] == ZERO_BYTE) {
        end -= 1
    }
    return copyOfRange(0, end)
}

/** The exclusive-or of two blocks, over the shorter of the two lengths. */
internal fun xor(lhs: ByteArray, rhs: ByteArray): ByteArray {
    val length = minOf(lhs.size, rhs.size)
    return ByteArray(length) { (lhs[it].toInt() xor rhs[it].toInt()).toByte() }
}

/** A byte written as two uppercase hexadecimal digits, for a log line. */
internal fun binToHexRep(value: ByteArray): String = value.joinToString("") { "%02X".format(it) }

/** The zero octet, named so a padding loop does not read as a bare literal. */
private const val ZERO_BYTE: Byte = 0

/** spec-cite ISO/IEC 8825-1 (BER) 8.1.2.4 — the low five bits that mark a high tag number. */
private const val HIGH_TAG_NUMBER_FORM = 0x1F

/**
 * Decodes a BER length field.
 *
 * spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — a leading octet below 0x80 is the
 * length itself; 0x81 means the length is in the next octet and 0x82 that it is
 * in the next two, most significant first. These prefixes belong to the
 * encoding, not to any card.
 *
 * The indefinite form (0x80) and any longer form are REFUSED. For an EF.CardAccess
 * or a protected response those are not a length, they are a lie.
 *
 * @return the decoded length, and how many octets the field occupied.
 * @throws CardError.CannotDecodeASN1Length
 */
internal fun asn1Length(data: ByteArray, from: Int = 0): Pair<Int, Int> {
    if (from >= data.size) throw CardError.CannotDecodeASN1Length
    val first = data[from].toInt() and BYTE_MASK
    // spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — the short form and the two long
    // forms this library admits.
    if (first < LONG_FORM_FLAG) return Pair(first, 1)
    if (first == LONG_FORM_ONE_OCTET) {
        if (from + 1 >= data.size) throw CardError.CannotDecodeASN1Length
        return Pair(data[from + 1].toInt() and BYTE_MASK, 2)
    }
    if (first == LONG_FORM_TWO_OCTETS) {
        if (from + 2 >= data.size) throw CardError.CannotDecodeASN1Length
        val high = data[from + 1].toInt() and BYTE_MASK
        val low = data[from + 2].toInt() and BYTE_MASK
        return Pair((high shl Byte.SIZE_BITS) or low, 3)
    }
    throw CardError.CannotDecodeASN1Length
}

/**
 * Encodes a length in BER form.
 *
 * spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — the short form below 0x80, then the
 * 0x81 and 0x82 long forms.
 *
 * @throws CardError.InvalidASN1Value for a length no two-octet form can express.
 */
internal fun toAsn1Length(length: Int): ByteArray {
    // spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — the form boundaries.
    if (length in 0 until LONG_FORM_FLAG) return byteArrayOf(length.toByte())
    if (length in LONG_FORM_FLAG..BYTE_MASK) {
        return byteArrayOf(LONG_FORM_ONE_OCTET.toByte(), length.toByte())
    }
    if (length in (BYTE_MASK + 1)..TWO_OCTET_MAXIMUM) {
        return byteArrayOf(
            LONG_FORM_TWO_OCTETS.toByte(),
            (length shr Byte.SIZE_BITS).toByte(),
            length.toByte(),
        )
    }
    throw CardError.InvalidASN1Value(NO_EXPECTED_TAG)
}

/**
 * Wraps a value in a BER-TLV data object with a single-octet tag.
 *
 * spec-cite ISO/IEC 7816-4 5.2 — a data object is a tag, a length and a value.
 */
internal fun wrapDO(tag: Int, value: ByteArray): ByteArray {
    val length = toAsn1Length(value.size)
    val out = ByteArray(1 + length.size + value.size)
    out[0] = tag.toByte()
    length.copyInto(out, 1)
    value.copyInto(out, 1 + length.size)
    return out
}

/**
 * Unwraps a BER-TLV data object, requiring the tag the caller expected.
 *
 * REQUIRING THE TAG IS THE CHECK, NOT A CONVENIENCE. The predecessor of the twin
 * only WARNED when a data object arrived under an unexpected tag and then used
 * its contents anyway; a comparison whose subject is unknown is not a check that
 * passed, it is a check that was never defined. Every caller here is reading a
 * buffer a card chose.
 *
 * @throws CardError.InvalidASN1Value when the tag differs or the object does not
 *   fit the buffer it was read from.
 */
internal fun unwrapDO(tag: Int, wrappedData: ByteArray): ByteArray {
    if (wrappedData.isEmpty() || (wrappedData[0].toInt() and BYTE_MASK) != (tag and BYTE_MASK)) {
        throw CardError.InvalidASN1Value(tag)
    }
    // A length that cannot be decoded is reported as an invalid VALUE for this
    // tag rather than as a bare length failure, because the caller asked for a
    // specific data object and that is what it did not get.
    val (length, fieldSize) = try {
        asn1Length(wrappedData, from = 1)
    } catch (_: CardError.CannotDecodeASN1Length) {
        throw CardError.InvalidASN1Value(tag)
    }
    val start = 1 + fieldSize
    if (start + length > wrappedData.size) {
        throw CardError.InvalidASN1Value(tag)
    }
    return wrappedData.copyOfRange(start, start + length)
}

/** 0..255 from a signed `Byte`, which is the only thing the wire means by it. */
private const val BYTE_MASK = 0xFF

/**
 * The BER long-form boundary and the two long forms this library admits.
 *
 * spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — published encoding rules, generic to
 * every BER structure ever written and specific to no card.
 */
private const val LONG_FORM_FLAG = 0x80

private const val LONG_FORM_ONE_OCTET = 0x81

private const val LONG_FORM_TWO_OCTETS = 0x82

/** The largest length a two-octet BER field can carry. */
private const val TWO_OCTET_MAXIMUM = 0xFFFF

/**
 * The tag reported when a length, rather than a tag, was the thing that could
 * not be encoded. `CardError.InvalidASN1Value` carries an `Int` on this platform
 * where iOS carries an optional; -1 is "no tag applies" rather than a tag value.
 */
private const val NO_EXPECTED_TAG = -1

/**
 * Overwrites [this] in place with zeros.
 *
 * ## WHAT THIS GUARANTEES, AND WHAT IT CANNOT
 *
 * It guarantees that THIS array no longer holds the secret when the call
 * returns. That is worth having: a key that lives for one step of a ceremony is
 * a smaller target than one that lives for the whole session.
 *
 * It does NOT guarantee that no copy survives, and saying otherwise would be the
 * kind of comfortable lie this project does not write down. On the JVM a moving
 * garbage collector may have relocated the array at any point, leaving the
 * original bytes in a region nothing here can name; every `copyOf()` on the way
 * in made another array with the same problem. Neither the language nor the
 * runtime offers a way to find them.
 *
 * `java.util.Arrays.fill` is used rather than a Kotlin loop so the write is a
 * call the JIT does not treat as a store to a value about to be discarded — the
 * same reason C code reaches for `explicit_bzero`. It is the most this platform
 * offers and it is less than the twin's: Swift has a deterministic
 * deinitialiser, and this platform HAS NO EQUIVALENT AT ALL. A finaliser is not
 * one — it may never run, and relying on it would be a guarantee where there is
 * none.
 */
internal fun ByteArray.wipe() {
    java.util.Arrays.fill(this, 0)
}
