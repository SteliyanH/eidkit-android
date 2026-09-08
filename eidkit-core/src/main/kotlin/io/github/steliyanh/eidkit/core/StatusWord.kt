/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

/**
 * A two-byte ISO 7816-4 status word.
 *
 * Mirrors `StatusWord` in the iOS twin, field for field. [sw1] and [sw2] are
 * `Byte` here and `UInt8` there — Kotlin has no unsigned byte in its Java-facing
 * surface, so [value] exposes the combined word as an unsigned [Int]. That is a
 * language difference, not a name divergence: docs/API-NAMES.md binds the NAMES.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1): safe to publish. Every property is a
 * `val` of a primitive.
 */
public data class StatusWord(public val sw1: Byte, public val sw2: Byte) {

    public constructor(value: Int) : this(
        ((value shr 8) and 0xFF).toByte(),
        (value and 0xFF).toByte(),
    )

    /** The combined word, 0x0000..0xFFFF. */
    public val value: Int get() = ((sw1.toInt() and 0xFF) shl 8) or (sw2.toInt() and 0xFF)

    public val isSuccess: Boolean get() = this == success

    // spec-cite ISO 7816-4 §5.1.3 — 61xx means "response bytes still available",
    // 6Cxx means "wrong Le, use this length". These are the two status words the
    // transport decorators react to, and they are generic to every ISO 7816-4
    // card. Nothing here is card knowledge.
    public val hasMoreDataAvailable: Boolean get() = (sw1.toInt() and 0xFF) == 0x61

    // spec-cite ISO 7816-4 §5.1.3 — 6Cxx, wrong Le. 0xFF is a byte mask.
    public val indicatesWrongLength: Boolean get() = (sw1.toInt() and 0xFF) == 0x6C

    public val hexString: String get() = "%04X".format(value)

    override fun toString(): String = hexString

    public companion object {
        // spec-cite ISO 7816-4 §5.1.3 — 9000, normal processing.
        public val success: StatusWord = StatusWord(0x90.toByte(), 0x00)
    }
}
