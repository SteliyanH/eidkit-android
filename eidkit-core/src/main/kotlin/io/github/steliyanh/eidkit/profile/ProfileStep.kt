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
