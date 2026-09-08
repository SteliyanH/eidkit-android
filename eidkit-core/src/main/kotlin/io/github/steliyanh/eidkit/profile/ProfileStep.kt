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

    internal companion object {
        /**
         * THE GRAMMAR OF A REFERENCE NAME. IT IS WRITTEN DOWN IN ONE PLACE AND
         * THIS IS THE ONE CHECK OF IT.
         *
         * `docs/CARD-PROFILE.md`, "The grammar of a dotted name":
         *
         * ```
         * dotted     ::=  component ( "." component )*
         * component  ::=  one or more characters, none of them "."
         * reference  ::=  "$" dotted
         * ```
         *
         * So: one or more dot-separated components, every one of them non-empty.
         * A leading dot, a trailing dot and a doubled dot are all the same fault
         * said three ways, and all three are refused at load.
         *
         * That section states the rule for `schemaVersion` as well, which is the
         * same shape with digits for components; [CardProfileLoader] checks that
         * one. ONE RULE ABOUT DOTTED STRINGS, TWO FIELDS THAT OBEY IT.
         *
         * ## WHY A REFUSAL AND NOT A PARSING RULE, WHICH IS THE WHOLE POINT
         *
         * `StepInterpreter.resolveProfileReference` splits a dotted name and
         * branches on HOW MANY PIECES IT GOT: exactly three reads the profile's
         * own metadata, any other count reads the operation context. The two
         * platforms' standard libraries disagreed about empty pieces — this
         * one's `split('.')` keeps them, the twin's `split(separator:)`
         * discarded them — so `keys..ref` was three pieces here and two there,
         * and `keys.signing.ref.` was four here and three there. Both loaders
         * accepted such a profile, so ONE REVIEWED PROFILE TOOK A DIFFERENT
         * BRANCH ON EACH PLATFORM, and that branch chooses both the octets sent
         * to the card and the [ValueProvenance] stamp the return-time check
         * reads back.
         *
         * Teaching one split to imitate the other would have settled the
         * disagreement while leaving it expressible. This deletes the space the
         * two could disagree in: no loaded profile carries an empty component,
         * so no split is ever asked what one means. The two splits were made
         * identical as well — the twin now keeps empty pieces, as this one
         * always did — so a later edit to THIS refusal cannot quietly reopen a
         * platform difference. It can only move both at once.
         */
        fun isWellFormedReferenceName(name: String): Boolean = name.split('.').none { it.isEmpty() }
    }
}

/**
 * What this library KNOWS about a step's effect on the state a card RETAINS.
 *
 * ## FOUR ANSWERS, NOT TWO, AND THE THIRD AND FOURTH ARE THE POINT
 *
 * This used to be a `Boolean` called `writesToCard`, and a `Boolean` has no
 * spelling for "I cannot know". So the code said `false` where it meant "not
 * decidable", and `false` is an ASSERTION: it is what a pre-write barrier, and a
 * load-time refusal, both read as "this step leaves the card as it found it".
 * The comment beside it went further and claimed every kind other than
 * [ProfileStepKind.changeReferenceData] "selects, reads, computes or
 * authenticates and leaves the card as it found it", which is not true of
 * [ProfileStepKind.mse] — MANAGE SECURITY ENVIRONMENT has modes that act on what
 * the card stores, and the mode is chosen by P1, which comes from the PROFILE.
 *
 * **This library must not assert what a profile-defined command does.** That
 * principle is already written into `CardSessionStatus`, which refuses to
 * categorise an operation as reading or writing because operations are named by
 * the profile. The same reasoning applies one layer down, to a step whose
 * PARAMETERS the profile supplies, and this type is where it is applied.
 *
 * Each entry names an OWNER rather than a degree of confidence. Two of them are
 * this library's own knowledge; the other two say who holds the knowledge
 * instead, which is what makes them actionable — a load-time refusal can name the
 * profile, and a stated limit can name the host.
 *
 * WIRE FORMAT: this type does NOT appear in profile JSON. The entry names are
 * `lowerCamelCase` for the same mirroring reason the wire enums are
 * (docs/API-NAMES.md rule 3): a name that differs between platforms is one
 * somebody will mistranslate.
 */
public enum class CardMutation {
    /**
     * THE LIBRARY KNOWS IT CANNOT MUTATE. The command is fully determined by this
     * library and by the standard, and nothing the profile supplies can turn it
     * into one that alters retained state.
     */
    none,

    /**
     * THE LIBRARY KNOWS IT MUTATES. The command exists in order to replace data
     * the card keeps, whatever parameters it is given.
     */
    writes,

    /**
     * THE PROFILE DECIDES, AND THE LIBRARY CANNOT. The instruction admits modes
     * whose effect on retained state differs, and the profile chooses the mode.
     * This is not "probably safe" and not "probably a write": it is a refusal to
     * answer a question this library is not entitled to answer.
     */
    profileDecided,

    /**
     * THE HOST DECIDES, AND THE LIBRARY CANNOT SEE IT. A [ProfileStepKind.native]
     * step is code the host registered under a name the host also wrote into its
     * own profile. This is an OWNERSHIP boundary rather than an admission of
     * ignorance, and it is the one long-standing limit of this classification: a
     * host that registers a native operation that writes owns the check itself.
     */
    hostDefined,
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
     * What this library knows about this kind's effect on retained card state.
     *
     * ## THE DEFINITION, STATED ONCE
     *
     * A step [CardMutation.writes] when the command it sends EXISTS IN ORDER TO
     * alter data the card keeps after the session ends, and the library can
     * determine that from the step kind alone, whatever the profile supplies as
     * parameters.
     *
     * ### WHAT THAT DELIBERATELY EXCLUDES, AND WHY EACH EXCLUSION IS EARNED
     *
     * **Retry counters.** [verify] consumes an attempt, and so does the PACE
     * ceremony a [native] step drives. That is retained state and it is real. It
     * is excluded ANYWAY, and the reason is not that it does not count — it is
     * that [CardMutation.writes] is the trigger for the caller's pre-write
     * barrier, and the barrier's entire content is a snapshot of what the card has
     * RETURNED so far. Presenting a credential is the step that authorises
     * everything after it, so a barrier placed before it is handed an empty
     * snapshot and a caller who believes otherwise:
     * `ProfileError.NoWriteStepToGuard` in a different costume. Worse, PACE runs
     * in EVERY operation, so counting it would make every operation a writing
     * operation and the barrier would mean nothing. A classification that is wide
     * enough to be useless protects nobody.
     *
     * **Volatile session state.** The currently selected file, the current
     * security environment as a SELECTION, the send sequence counter. All of it
     * dies with the session, so none of it is retained state.
     *
     * ### WHAT IT NOW INCLUDES THAT IT DID NOT
     *
     * Nothing moved INTO [CardMutation.writes]. What changed is that two kinds
     * moved OUT of the silent `false` and into [CardMutation.profileDecided],
     * where the library says so rather than assuming. Keeping the write set
     * exactly as narrow as it was is deliberate: the barrier fires in the same
     * place it always did, so no established behaviour moved.
     */
    public val mutation: CardMutation
        get() = when (this) {
            // Fully determined here. `select` names a file the profile chose, but
            // selecting is not storing; `readBinary` reads; `generalAuthenticate`
            // is the PACE ceremony's own exchange; `verify` presents a password and
            // stores none. In each case this library builds the whole command
            // header itself and no profile-supplied parameter can change what the
            // instruction is for.
            select, readBinary, generalAuthenticate, verify -> CardMutation.none

            // Replaces a password the card stores. The one unambiguous write in the
            // vocabulary, and the only thing a pre-write barrier fires on.
            changeReferenceData -> CardMutation.writes

            // MANAGE SECURITY ENVIRONMENT'S MODE IS CHOSEN BY P1, AND P1 COMES FROM
            // THE PROFILE. The standard gives the instruction a family of modes: one
            // merely SELECTS a security environment for the commands that follow,
            // which is session state, and others act on the environments the card
            // STORES, which is not. This library forwards P1 and P2 unexamined —
            // deliberately, because reading meaning into a card's parameter bytes is
            // exactly the card knowledge this library refuses to hold — and
            // therefore cannot say which mode was asked for. It says that, instead
            // of guessing.
            //
            // PERFORM SECURITY OPERATION'S P1 AND P2 NAME THE OPERATION, and both
            // come from the profile too. Its parameter space is open and extensible
            // by the card's own specification; some operations compute and return a
            // value, others cause the card to retain one. Same answer, same reason.
            mse, pso -> CardMutation.profileDecided

            // Code the HOST registered, named by the HOST's own profile. Not a
            // question this library is ignorant about — a question it is not the
            // owner of.
            native -> CardMutation.hostDefined
        }

    /**
     * Whether a step of this kind is one this library KNOWS mutates the card.
     *
     * The trigger for the caller's pre-write barrier, and its meaning and its
     * membership are both unchanged: [changeReferenceData] and nothing else. It is
     * now DERIVED from [mutation] rather than stated separately, so the two cannot
     * drift.
     */
    public val writesToCard: Boolean get() = mutation == CardMutation.writes

    /**
     * Whether this library is unable to promise that a step of this kind leaves
     * the card as it found it.
     *
     * True for a known write AND for a step whose effect the PROFILE decides.
     * False for [native], because that is the HOST's, by name, and the host owns
     * the check — the one exclusion here, and the same one this classification has
     * always carried.
     *
     * THIS IS THE PREDICATE THE LOAD-TIME REFUSALS AND THE BARRIER'S AVAILABILITY
     * BOTH READ. [writesToCard] decides where the barrier FIRES; this decides
     * whether a barrier is worth offering at all, and whether an operation this
     * library runs unguarded may contain the step.
     */
    public val mayMutateCard: Boolean
        get() = mutation == CardMutation.writes || mutation == CardMutation.profileDecided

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
 *
 * THE CONSTRUCTOR IS `internal`, matching the twin and for the reason given at
 * length on [CardProfile]: a step is what the load-time refusals inspect, so a
 * public way to build one is a way past all of them. A step is obtained by
 * loading a profile.
 */
public class ProfileStep internal constructor(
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
