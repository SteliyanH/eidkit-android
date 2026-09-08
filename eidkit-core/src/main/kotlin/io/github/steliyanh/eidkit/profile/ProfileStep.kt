/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

/**
 * A value written in a profile: a literal, an integer, or a `$`-prefixed
 * reference.
 *
 * **THERE IS NO EXPRESSION LANGUAGE, AND THERE WILL NOT BE ONE.** A reference is
 * `$` followed by a dotted name. The resolvable profile paths are
 * `$keys.<name>.ref`, `$keys.<name>.signatureLength`,
 * `$credentials.<name>.keyRef` and `$credentials.<name>.length`; anything else
 * resolves against the operation context. That is the whole of it.
 *
 * This is the lesson of every project that tried to build a general smart card
 * DSL: they all ended up embedding a scripting language. **If a proposed profile
 * field would require the interpreter to grow a loop or an expression evaluator,
 * it belongs in code.**
 */
public sealed class ProfileValue {
    public class Literal(bytes: ByteArray) : ProfileValue() {
        private val storage: ByteArray = bytes.copyOf()
        public val bytes: ByteArray get() = storage.copyOf()
    }

    public data class Integer(public val value: Int) : ProfileValue()

    public data class Reference(public val name: String) : ProfileValue()
}

/**
 * What a step does. WIRE FORMAT: these raw values appear in profile JSON that
 * both platforms parse.
 *
 * EIGHT, AND NO MORE. There are no loops and no conditionals. When a step needs
 * real logic — hashing a challenge, deriving a key — it is [native] and names an
 * operation registered in code; it does not attempt to describe the computation.
 * Cryptography is on the code side of that line without exception.
 */
public enum class ProfileStepKind(public val wireValue: String) {
    select("select"),
    readBinary("readBinary"),
    mse("mse"),
    generalAuthenticate("generalAuthenticate"),
    verify("verify"),
    changeReferenceData("changeReferenceData"),
    pso("pso"),
    native("native"),
    ;

    /**
     * Whether a step of this kind MUTATES the card.
     *
     * EXACTLY ONE KIND DOES. [changeReferenceData] replaces a password the card
     * stores; every other kind selects, reads, computes or authenticates and
     * leaves the card as it found it.
     *
     * [verify] is deliberately NOT one of these. It PRESENTS a password rather
     * than storing one, and it is the step that authorises everything after it,
     * so treating it as a write would put a caller's inspection before the card
     * had returned anything worth inspecting.
     *
     * [native] is NOT one either, and that is a stated limit rather than an
     * oversight: a native operation is code the HOST registered and this library
     * cannot see inside it. A host that registers one that writes owns the check
     * itself.
     *
     * THIS IS THE ONE PLACE THE LIBRARY DECIDES WHAT "BEFORE THE WRITE" MEANS,
     * and it is a property of a STEP rather than of an OPERATION. The library
     * dispatches steps, so it knows what each one does; operations are NAMED by
     * the profile, which the host supplies and may define freely, which is
     * exactly why `CardSessionStatus` refuses to categorise them as reading or
     * writing. The distinction survives here because it is made one layer lower.
     */
    public val writesToCard: Boolean get() = this == changeReferenceData

    public companion object {
        public fun fromWireValue(value: String): ProfileStepKind? = entries.firstOrNull { it.wireValue == value }
    }
}

/**
 * One step of a profile operation.
 *
 * Wire keys, identical on both platforms by definition: `op`, `file`,
 * `wholeFile`, `into`, `p1`, `p2`, `keyRef`, `data`, `le`, `credential`,
 * `native`, `expectSw`, `onSw`.
 *
 * THREAD SAFETY: safe to publish. All `val`, read-only collections.
 */
public class ProfileStep(
    public val kind: ProfileStepKind,
    /** The profile's name for the file this step acts on. */
    public val file: String? = null,
    /** `wholeFile`: read the file in one extended-length command. */
    public val readWholeFile: Boolean = false,
    /** `into`: the context key this step's result is stored under. */
    public val into: String? = null,
    public val p1: Byte? = null,
    public val p2: Byte? = null,
    public val keyReference: ProfileValue? = null,
    public val data: ProfileValue? = null,
    public val le: ProfileValue? = null,
    public val credential: String? = null,
    /** The registered native operation this step names. */
    public val native: String? = null,
    /** Status words this step accepts as success in addition to 9000. spec-cite ISO 7816-4 */
    public val expectSw: List<StatusWordPattern> = emptyList(),
    /** Step-local status-word meanings, which outrank the profile's table. */
    public val onSw: List<Pair<StatusWordPattern, StatusWordMapping>> = emptyList(),
)
