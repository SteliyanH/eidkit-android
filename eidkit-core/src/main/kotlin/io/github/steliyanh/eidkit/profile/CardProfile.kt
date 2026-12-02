/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

/**
 * How a file is selected.
 *
 * WIRE FORMAT. These raw values appear in JSON that both platforms parse, so
 * they are identical by definition rather than by convention
 * (docs/API-NAMES.md rule 4).
 *
 * The ENTRY names are `lowerCamelCase` and not `SCREAMING_SNAKE_CASE`, against
 * Kotlin convention and deliberately: docs/API-NAMES.md rule 3 says an entry
 * name that differs between platforms is one someone will mistranslate. The
 * ktlint rule that would object is disabled in .editorconfig, with that reason.
 */
public enum class FileSelectionMode(public val wireValue: String) {
    masterFile("MF"),
    fileIdentifier("FID"),
    dedicatedFile("DF"),
    path("PATH"),
    ;

    public companion object {
        public fun fromWireValue(value: String): FileSelectionMode? = entries.firstOrNull { it.wireValue == value }
    }
}

/** Wire format: the credential kinds a profile may declare. */
public enum class CredentialKind(public val wireValue: String) {
    pace("PACE"),
    ;

    public companion object {
        public fun fromWireValue(value: String): CredentialKind? = entries.firstOrNull { it.wireValue == value }
    }
}

/**
 * The two key slot kinds a profile may describe.
 *
 * IT CARRIES NO BYTE VALUE, AND THAT IS A FIX. Which reference byte identifies
 * an RSA or an EC key is CARD KNOWLEDGE and lives in the profile's `keys`
 * section. The predecessors put it in the enum's raw value and then hard-coded
 * `.rsa` at both iOS call sites, which is the reason `keyType` on `EIDReader.signChallenge` has no default.
 */
public enum class CardKeyType(public val wireValue: String) {
    rsa("rsa"),
    ec("ec"),
    ;

    public companion object {
        public fun fromWireValue(value: String): CardKeyType? = entries.firstOrNull { it.wireValue == value }
    }
}

/** A file the profile can reach, by whatever name the profile gave it. */
public class ProfileFile internal constructor(
    public val name: String,
    public val mode: FileSelectionMode,
    identifier: ByteArray,
    /** The name of the file this one is selected under, if any. */
    public val under: String? = null,
) {
    private val identifierStorage: ByteArray = identifier.copyOf()

    public val identifier: ByteArray get() = identifierStorage.copyOf()
}

/** A credential the profile declares, and the reference the card knows it by. */
public class ProfileCredential internal constructor(
    public val name: String,
    public val kind: CredentialKind,
    public val keyReference: Byte,
    public val length: Int?,
)

/**
 * One key slot: the reference byte and the signature length it produces.
 *
 * [signatureLength] is NULL when the profile wrote `"auto"`: the length is then
 * read, at the step that uses it, from the public key of the certificate the
 * operation has already read into `certificate` — the modulus for RSA, twice
 * the curve order for EC. A fixed number is a guess about the card's key size,
 * and a wrong guess fails signing; the certificate is the card's own statement.
 */
public class ProfileKeySlot internal constructor(public val reference: Byte, public val signatureLength: Int?)

/** A named key, with one slot per [CardKeyType] the card offers. */
public class ProfileKey internal constructor(
    public val name: String,
    public val slots: Map<CardKeyType, ProfileKeySlot>,
) {
    public fun slot(keyType: CardKeyType): ProfileKeySlot? = slots[keyType]
}

/** A named operation: a list of steps, and what must be established first. */
public class ProfileOperation internal constructor(
    public val name: String,
    public val requires: List<String>,
    public val steps: List<ProfileStep>,
)

/**
 * Layer 2's data: one card, described.
 *
 * **THE LIBRARY SHIPS NO REAL PROFILE AND NEVER FETCHES ONE.** It ships the JSON
 * Schema, this loader, the step interpreter, the protocol engines and an EMPTY
 * template. No file identifier, no application identifier, no key reference and
 * no status-word meaning is compiled into the artifact. A card change is an edit
 * to a data file in the consuming application, not a release of this library.
 *
 * No remote profile loading, at all, in v1. A profile that can be swapped at run
 * time is a code-execution-adjacent surface; if that is ever wanted it is a
 * deliberate v2 behind its own interface and its own security review.
 *
 * THREAD SAFETY: safe to publish. Every property is a `val` of an immutable
 * value or a read-only collection.
 *
 * @throws ProfileError from every accessor below.
 *
 * ## THE CONSTRUCTOR IS UNREACHABLE, AND THAT IS A CORRECTION
 *
 * It was public. Every load-time invariant this library holds — the refusal of a
 * preamble that may mutate, the refusal of a write in an operation the library
 * says does not write, the signing floor, the acyclic `under` check, referential
 * integrity, the schema version — is enforced by [CardProfileLoader] and by
 * nothing else. A public constructor is a second door into the same room with no
 * lock on it: a host could assemble the exact profile the loader exists to refuse
 * and hand it to `EIDReader`, and every one of those checks would simply not have
 * happened.
 *
 * THE iOS TWIN NEVER HAD THAT DOOR. Swift makes a memberwise initialiser internal
 * unless it is written out, so the twin's equivalent has always been unreachable
 * from outside the module — not by design, but the property held. The asymmetry
 * meant a profile invariant was a guarantee on one platform and a convention on
 * the other, which is exactly the class of divergence this library exists to
 * delete.
 *
 * ## WHY `private` AND A FACTORY, AND NOT SIMPLY `internal`
 *
 * BECAUSE `internal` IS NOT A GUARANTEE ON THIS PLATFORM AND IS ONE ON THE TWIN,
 * AND THAT DIFFERENCE WAS MEASURED RATHER THAN ASSUMED. Kotlin compiles an
 * `internal` constructor to a PUBLIC JVM constructor — `javap` on the class file
 * shows it — so `internal` stops a Kotlin consumer and does nothing whatever to a
 * Java one, who may write `new CardProfile(...)` and walk past every check above.
 * Swift's `internal` has no such hole. Mirroring the KEYWORD would therefore have
 * mirrored the appearance of the property and not the property, which is the
 * failure mode `docs/API-NAMES.md` rule 1 exists to name.
 *
 * So the primary constructor is `private` — genuinely absent from the class's
 * public JVM surface, which `ProfileVisibilityTest` asserts by reflection rather
 * than by reading — and [of] is the `internal` way in, name-mangled by the
 * compiler as internal functions are. A profile is built by LOADING one. That is
 * the only way in, on both platforms.
 *
 * ## THE OTHER PROFILE TYPES ARE `internal constructor`, AND THAT IS ENOUGH
 *
 * [ProfileFile], [ProfileCredential], [ProfileKeySlot], [ProfileKey],
 * [ProfileOperation] and [ProfileStep] get the Kotlin-level parity and not the
 * private-constructor treatment, deliberately and not from fatigue: none of them
 * can be handed to `EIDReader`. The only thing that can is a [CardProfile], and it
 * cannot be assembled at all. Closing the door that leads somewhere is the fix;
 * closing six that lead nowhere would be ceremony.
 */
public class CardProfile private constructor(
    public val schemaVersion: String,
    public val profileVersion: String,
    public val cardIdentifier: String,
    public val cardName: String,
    public val files: Map<String, ProfileFile>,
    public val fileGroups: Map<String, List<String>>,
    public val credentials: Map<String, ProfileCredential>,
    public val keys: Map<String, ProfileKey>,
    public val statusWords: StatusWordTable,
    public val operations: Map<String, ProfileOperation>,
) {
    /**
     * True for a profile that validates structurally and describes nothing — a
     * profile still being written, or one whose sections were deliberately left
     * empty. Emptiness is not malformedness, which is why such a profile loads.
     *
     * IT IS FALSE FOR THE SHIPPED TEMPLATE, AND THAT CHANGED. The template used
     * to be empty, so "is this empty?" and "is this the shipped example?" had the
     * same answer and one property served both. The template is now a complete
     * worked example of invented values, so the two questions have come apart.
     * This one is still about emptiness. The other is
     * `cardIdentifier == CardProfileLoader.templateCardIdentifier`, which is what
     * a host checks at start-up.
     *
     * NOTE A PRE-EXISTING MIRROR DIFFERENCE, RECORDED RATHER THAN CHANGED HERE:
     * this predicate also requires `keys` to be empty and the iOS twin's does
     * not. Both are false for the shipped template and both are true for a
     * wholly empty profile, so nothing in either repository turns on it, but a
     * profile carrying key slots and nothing else is a template on iOS and not
     * here. Reconciling it is a two-repository change to a public property and
     * belongs in its own review, not in this one.
     */
    public val isTemplate: Boolean
        get() = files.isEmpty() && credentials.isEmpty() && keys.isEmpty() && operations.isEmpty()

    /**
     * Asserts that this profile provides the operations the host needs.
     *
     * CALL IT AT START-UP. It turns "the profile shipped describes nothing"
     * or "somebody deleted the signing operation" into a launch-time failure
     * instead of a failure with a card held against the phone. It is also what
     * lets emptiness be legal at load: the template is well formed, and this is
     * where being empty stops being acceptable.
     *
     * IT RAISES `RequiredCapabilityMissing`, NOT `UndefinedOperation`. The two
     * say different things — "this host cannot work with this profile" against
     * "something asked for an operation by name and it is not there" — and the
     * twin distinguishes them at exactly this line.
     *
     * @throws ProfileError.RequiredCapabilityMissing naming the first operation
     *   the profile does not provide.
     */
    public fun validate(requiringOperations: List<String>) {
        for (name in requiringOperations) {
            if (name !in operations) {
                throw ProfileError.RequiredCapabilityMissing(name)
            }
        }
    }

    /** @throws ProfileError.UndefinedOperation */
    public fun operation(named: String): ProfileOperation =
        operations[named] ?: throw ProfileError.UndefinedOperation(named)

    /** @throws ProfileError.DanglingReference */
    public fun file(named: String): ProfileFile = files[named] ?: throw ProfileError.DanglingReference("files", named)

    /** @throws ProfileError.DanglingReference */
    public fun credential(named: String): ProfileCredential =
        credentials[named] ?: throw ProfileError.DanglingReference("credentials", named)

    /** @throws ProfileError.DanglingReference */
    public fun key(named: String): ProfileKey = keys[named] ?: throw ProfileError.DanglingReference("keys", named)

    public companion object {
        /** The schema range this library accepts. Anything else is rejected AT LOAD. */
        public const val supportedSchemaVersions: String = "1.x"

        /**
         * The ONLY way to build one, and it is `internal` so that way is
         * [CardProfileLoader].
         *
         * It exists because the primary constructor is `private` rather than
         * `internal`; see the note on this class for the measurement that forced
         * that choice. Nothing here validates: this is the assembly step the
         * loader reaches after it has finished refusing.
         */
        @Suppress("LongParameterList")
        internal fun of(
            schemaVersion: String,
            profileVersion: String,
            cardIdentifier: String,
            cardName: String,
            files: Map<String, ProfileFile>,
            fileGroups: Map<String, List<String>>,
            credentials: Map<String, ProfileCredential>,
            keys: Map<String, ProfileKey>,
            statusWords: StatusWordTable,
            operations: Map<String, ProfileOperation>,
        ): CardProfile = CardProfile(
            schemaVersion,
            profileVersion,
            cardIdentifier,
            cardName,
            files,
            fileGroups,
            credentials,
            keys,
            statusWords,
            operations,
        )
    }
}
