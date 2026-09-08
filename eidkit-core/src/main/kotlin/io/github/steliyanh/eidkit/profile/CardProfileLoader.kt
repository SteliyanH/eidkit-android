/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

// `StandardOperation.establishSession` IS TAKEN FROM THE LAYER ABOVE, AND IT IS
// A WIRE STRING RATHER THAN A DEPENDENCY. The name is part of the contract
// between a profile and this library; writing the literal here as well would be
// one wire value spelled in two files, which is what docs/API-NAMES.md exists to
// prevent. The iOS twin reads the same constant from the same place.
import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.information
import io.github.steliyanh.eidkit.operations.StandardOperation
import java.io.InputStream

/**
 * Reads and strictly validates a card profile.
 *
 * STRICT ON PURPOSE. An unknown field or a missing required field is a hard
 * failure AT LOAD, not at first use: a malformed profile must never reach the
 * card. The `schemaVersion` is checked against
 * [CardProfile.supportedSchemaVersions] and anything outside it is rejected.
 *
 * DIVERGENCE 2, AND AN UNAVOIDABLE ONE (docs/API-NAMES.md §4). iOS has
 * `load(contentsOf: URL)`; this platform has [load] taking an [InputStream],
 * because profiles are read from APK assets, which are streams and not files.
 * Neither platform exposes a URL-taking overload, so neither has a place to grow
 * network loading behind.
 */
public object CardProfileLoader {

    /**
     * Reads, validates and returns a profile.
     *
     * THE ORDER OF THE CHECKS IS PART OF THE CONTRACT:
     *
     *  1. the bytes must be one JSON document;
     *  2. no key the schema does not define may appear, at any level;
     *  3. `schemaVersion` is checked BEFORE anything else is interpreted, so a
     *     profile from a future schema is never parsed under this build's
     *     assumptions about what its fields mean;
     *  4. each section is parsed, and a field whose value is present but of the
     *     wrong TYPE is refused here rather than defaulted;
     *  5. finally every name the profile mentions must be a name the same
     *     profile defines.
     *
     * Step 5 is what makes a strictly validated EMPTY profile coherent: an empty
     * profile refers to nothing, so it passes, and the shipped template loads.
     * Emptiness is not malformedness — see [CardProfile.isTemplate].
     *
     * @throws ProfileError — TYPED, and the whole parser beneath it is too.
     */
    public fun load(data: ByteArray): CardProfile {
        val text = data.toString(Charsets.UTF_8)
        val root = JSONCursor(JSONValue.parse(text))
        return parse(root)
    }

    /** The major schema version this build implements. */
    private const val SUPPORTED_MAJOR_VERSION = 1

    private fun parse(root: JSONCursor): CardProfile {
        root.requireOnly(
            setOf(
                "\$schema",
                "schemaVersion",
                "profileVersion",
                "card",
                "files",
                "fileGroups",
                "credentials",
                "keys",
                "statusWords",
                "operations",
            ),
        )

        // Version first: a profile from a schema this build does not implement
        // must not be interpreted at all, not even far enough to report a
        // second problem with it.
        val schemaVersion = root.cursor("schemaVersion").string()
        checkSchemaVersion(schemaVersion)
        val profileVersion = root.cursor("profileVersion").string()

        val card = root.cursor("card")
        card.requireOnly(setOf("id", "name"))

        val profile = CardProfile(
            schemaVersion = schemaVersion,
            profileVersion = profileVersion,
            cardIdentifier = card.cursor("id").string(),
            cardName = card.cursor("name").string(),
            files = parseFiles(root.cursor("files")),
            fileGroups = root.cursor("fileGroups").mapObject { _, entry -> entry.stringArray() },
            credentials = parseCredentials(root.cursor("credentials")),
            keys = parseKeys(root.cursor("keys")),
            statusWords = parseStatusWords(root.cursor("statusWords")),
            operations = parseOperations(root.cursor("operations")),
        )
        checkReferentialIntegrity(profile)
        checkSessionEstablishmentWritesNothing(profile)
        Log.profile.information {
            "loaded card profile '${profile.cardIdentifier}' version $profileVersion, schema $schemaVersion"
        }
        return profile
    }

    private fun checkSchemaVersion(version: String) {
        val major = version.substringBefore('.').toIntOrNull()
            ?: throw ProfileError.InvalidValue("schemaVersion", "expected a dotted version such as \"1.0\"")
        if (major != SUPPORTED_MAJOR_VERSION) {
            throw ProfileError.UnsupportedSchemaVersion(version, CardProfile.supportedSchemaVersions)
        }
    }

    private fun parseFiles(cursor: JSONCursor): Map<String, ProfileFile> = cursor.mapObject { name, entry ->
        entry.requireOnly(setOf("select", "id", "path", "under"))
        val raw = entry.cursor("select").string()
        val mode = FileSelectionMode.fromWireValue(raw) ?: throw ProfileError.InvalidValue(
            "${entry.path}.select",
            "expected one of ${FileSelectionMode.entries.joinToString(", ") { it.wireValue }}",
        )
        // The master file has no identifier to select it by, and the two
        // identifier modes and the path mode each read a different field. Which
        // field is required is decided by the mode, which is why this cannot be
        // one uniform "read the id" step.
        val identifier = when (mode) {
            FileSelectionMode.masterFile -> entry.optionalCursor("id")?.hexBytes() ?: ByteArray(0)
            FileSelectionMode.fileIdentifier, FileSelectionMode.dedicatedFile -> entry.cursor("id").hexBytes()
            FileSelectionMode.path -> entry.cursor("path").hexBytes()
        }
        ProfileFile(name, mode, identifier, entry.optionalString("under"))
    }

    private fun parseCredentials(cursor: JSONCursor): Map<String, ProfileCredential> = cursor.mapObject { name, entry ->
        entry.requireOnly(setOf("type", "keyRef", "length"))
        val raw = entry.cursor("type").string()
        val kind = CredentialKind.fromWireValue(raw) ?: throw ProfileError.InvalidValue(
            "${entry.path}.type",
            "expected one of ${CredentialKind.entries.joinToString(", ") { it.wireValue }}",
        )
        val length = entry.optionalInt("length")
        if (length != null && length <= 0) {
            throw ProfileError.InvalidValue("${entry.path}.length", "must be positive")
        }
        ProfileCredential(name, kind, entry.cursor("keyRef").hexByte(), length)
    }

    private fun parseKeys(cursor: JSONCursor): Map<String, ProfileKey> = cursor.mapObject { name, entry ->
        entry.requireOnly(CardKeyType.entries.mapTo(mutableSetOf()) { it.wireValue })
        val slots = mutableMapOf<CardKeyType, ProfileKeySlot>()
        for (keyType in CardKeyType.entries) {
            val slot = entry.optionalCursor(keyType.wireValue) ?: continue
            slot.requireOnly(setOf("ref", "signatureLength"))
            val signatureLength = slot.cursor("signatureLength").int()
            if (signatureLength <= 0) {
                throw ProfileError.InvalidValue("${slot.path}.signatureLength", "must be positive")
            }
            slots[keyType] = ProfileKeySlot(slot.cursor("ref").hexByte(), signatureLength)
        }
        ProfileKey(name, slots)
    }

    private fun parseStatusWords(cursor: JSONCursor): StatusWordTable {
        val entries = mutableListOf<Pair<StatusWordPattern, StatusWordMapping>>()
        for ((raw, value) in cursor.objectMembers()) {
            val entry = JSONCursor(value, "${cursor.path}.$raw")
            val pattern = StatusWordPattern.parse(raw) ?: throw ProfileError.InvalidValue(
                entry.path,
                "status word keys are four hexadecimal characters, with '?' as a wildcard nibble",
            )
            entries.add(pattern to parseStatusWordMapping(entry))
        }
        return StatusWordTable(entries)
    }

    private fun parseStatusWordMapping(cursor: JSONCursor): StatusWordMapping {
        cursor.requireOnly(setOf("error", "name"))
        val error = cursor.cursor("error").string()
        if (error == CUSTOM_MAPPING) {
            val name = cursor.cursor("name").string()
            if (name.isEmpty()) {
                throw ProfileError.InvalidValue("${cursor.path}.name", "must not be empty")
            }
            return StatusWordMapping.Custom(name)
        }
        val known = StatusWordMapping.KnownError.fromWireValue(error) ?: throw ProfileError.InvalidValue(
            "${cursor.path}.error",
            "expected one of " +
                (StatusWordMapping.KnownError.entries.map { it.wireValue } + CUSTOM_MAPPING).joinToString(", "),
        )
        // A name on a KNOWN mapping is refused rather than ignored: it means the
        // author expected their name to reach the caller, and it would not.
        if (cursor.optionalCursor("name") != null) {
            throw ProfileError.UnknownField("${cursor.path}.name")
        }
        return StatusWordMapping.Known(known)
    }

    private fun parseOperations(cursor: JSONCursor): Map<String, ProfileOperation> = cursor.mapObject { name, entry ->
        entry.requireOnly(setOf("requires", "steps"))
        val requires = entry.optionalStringArray("requires").orEmpty()
        for (requirement in requires) {
            if (!requirement.startsWith(REQUIREMENT_PREFIX)) {
                throw ProfileError.InvalidValue(
                    "${entry.path}.requires",
                    "requirements are written as \"${REQUIREMENT_PREFIX}<credential>\"",
                )
            }
        }
        ProfileOperation(name, requires, entry.cursor("steps").array().map { parseStep(it) })
    }

    private fun parseStep(cursor: JSONCursor): ProfileStep {
        cursor.requireOnly(
            setOf(
                "op", "file", "wholeFile", "into", "p1", "p2", "keyRef",
                "data", "le", "credential", "native", "expectSw", "onSw",
            ),
        )
        val raw = cursor.cursor("op").string()
        val kind = ProfileStepKind.fromWireValue(raw) ?: throw ProfileError.InvalidValue(
            "${cursor.path}.op",
            "expected one of ${ProfileStepKind.entries.joinToString(", ") { it.wireValue }}",
        )

        val step = ProfileStep(
            kind = kind,
            file = cursor.optionalString("file"),
            // ABSENT MEANS false; PRESENT-BUT-MISTYPED THROWS. `optionalBool`
            // holds that distinction, and the whole reason it exists.
            readWholeFile = cursor.optionalBool("wholeFile") ?: false,
            into = cursor.optionalString("into"),
            p1 = cursor.optionalHexByte("p1"),
            p2 = cursor.optionalHexByte("p2"),
            keyReference = cursor.optionalCursor("keyRef")?.let { profileValue(it) },
            data = cursor.optionalCursor("data")?.let { profileValue(it) },
            le = cursor.optionalCursor("le")?.let { profileValue(it) },
            credential = cursor.optionalString("credential"),
            native = cursor.optionalString("native"),
            expectSw = parsePatterns(cursor.optionalCursor("expectSw")),
            onSw = parseOverrides(cursor.optionalCursor("onSw")),
        )
        checkStepShape(step, cursor.path)
        return step
    }

    private fun parsePatterns(cursor: JSONCursor?): List<StatusWordPattern> = cursor?.array().orEmpty().map { entry ->
        StatusWordPattern.parse(entry.string())
            ?: throw ProfileError.InvalidValue(entry.path, "not a status word pattern")
    }

    private fun parseOverrides(cursor: JSONCursor?): List<Pair<StatusWordPattern, StatusWordMapping>> {
        if (cursor == null) return emptyList()
        return cursor.objectMembers().map { (raw, value) ->
            val entry = JSONCursor(value, "${cursor.path}.$raw")
            val pattern = StatusWordPattern.parse(raw)
                ?: throw ProfileError.InvalidValue(entry.path, "not a status word pattern")
            pattern to parseStatusWordMapping(entry)
        }
    }

    /**
     * A step value: an integer, a `$` reference, or a hexadecimal literal.
     *
     * THERE IS NO EXPRESSION LANGUAGE HERE AND THERE WILL NOT BE ONE. A
     * reference is a name that gets looked up; see [ProfileValue].
     */
    private fun profileValue(cursor: JSONCursor): ProfileValue {
        cursor.value.intValue?.let { return ProfileValue.Integer(it) }
        val text = cursor.string()
        if (text.startsWith(REFERENCE_PREFIX)) {
            val name = text.removePrefix(REFERENCE_PREFIX)
            if (name.isEmpty()) {
                throw ProfileError.InvalidValue(cursor.path, "empty variable reference")
            }
            return ProfileValue.Reference(name)
        }
        return ProfileValue.Literal(cursor.hexBytes())
    }

    /**
     * Rejects a step missing a field its own kind requires.
     *
     * AT LOAD, NOT AT THE CARD. A `pso` step with no `data` is a profile that
     * cannot run, and the moment to find that out is start-up rather than with
     * a card held against the phone.
     */
    private fun checkStepShape(step: ProfileStep, path: String) {
        fun require(present: Boolean, field: String) {
            if (!present) throw ProfileError.MissingRequiredField("$path.$field")
        }
        when (step.kind) {
            ProfileStepKind.select -> require(step.file != null, "file")
            ProfileStepKind.readBinary -> {
                require(step.file != null, "file")
                require(step.into != null, "into")
            }
            ProfileStepKind.mse -> {
                require(step.p1 != null, "p1")
                require(step.p2 != null, "p2")
            }
            ProfileStepKind.generalAuthenticate -> require(step.data != null, "data")
            ProfileStepKind.verify -> require(step.credential != null, "credential")
            ProfileStepKind.changeReferenceData, ProfileStepKind.pso -> {
                require(step.p1 != null, "p1")
                require(step.p2 != null, "p2")
                require(step.data != null, "data")
            }
            ProfileStepKind.native -> require(step.native != null, "native")
        }
    }

    /**
     * Every name a profile mentions must be a name the same profile defines.
     *
     * This is what makes an empty profile coherent and a nearly-right one fail:
     * an empty profile refers to nothing, so it passes; a profile with one
     * dangling reference fails at load, which is the whole point.
     */
    private fun checkReferentialIntegrity(profile: CardProfile) {
        for ((groupName, members) in profile.fileGroups) {
            for (member in members) {
                if (member !in profile.files) {
                    throw ProfileError.DanglingReference("fileGroups.$groupName", member)
                }
            }
        }
        for ((name, file) in profile.files) {
            val under = file.under
            if (under != null && under !in profile.files) {
                throw ProfileError.DanglingReference("files.$name.under", under)
            }
        }
        checkFileParentsAreAcyclic(profile)
        for ((operationName, operation) in profile.operations) {
            for (requirement in operation.requires) {
                val credential = requirement.removePrefix(REQUIREMENT_PREFIX)
                if (credential !in profile.credentials) {
                    throw ProfileError.DanglingReference("operations.$operationName.requires", credential)
                }
            }
            operation.steps.forEachIndexed { index, step ->
                val path = "operations.$operationName.steps[$index]"
                val file = step.file
                // A step's `file` may name a single file OR a file group: a
                // chunked read of a certificate chain names the group.
                if (file != null && file !in profile.files && file !in profile.fileGroups) {
                    throw ProfileError.DanglingReference("$path.file", file)
                }
                val credential = step.credential
                if (credential != null && credential !in profile.credentials) {
                    throw ProfileError.DanglingReference("$path.credential", credential)
                }
            }
        }
    }

    /**
     * A file's `under` chain must TERMINATE.
     *
     * THE PARENT EXISTING IS NOT THE SAME QUESTION AS THE GRAPH BEING FINITE,
     * and the check above only ever asked the first one. Two files that name
     * each other as parent — or one that names itself — both pass it.
     * `CardSession.select` selects the parent before the child, recursively,
     * with no depth bound and no visited set, so a cycle is unbounded recursion
     * inside a card session: the stack goes, with a card against the reader, and
     * no error reaches anybody.
     *
     * THE GUARD IS HERE AND NOT IN `select`, DELIBERATELY. A depth limit in
     * `select` would have to invent a number, and would report exhaustion rather
     * than the actual fault. A cycle is a property of the PROFILE, decidable
     * from the profile alone, and this loader's contract is that such a thing is
     * a hard failure at load and never a surprise at first use.
     */
    private fun checkFileParentsAreAcyclic(profile: CardProfile) {
        for (name in profile.files.keys.sorted()) {
            val visited = mutableSetOf(name)
            var current = name
            while (true) {
                val parent = profile.files[current]?.under ?: break
                if (!visited.add(parent)) {
                    throw ProfileError.InvalidValue(
                        "files.$current.under",
                        "'$parent' is already in this file's own chain of parents",
                    )
                }
                current = parent
            }
        }
    }

    /**
     * The library's own preamble MUST NOT WRITE TO THE CARD.
     *
     * ## THE ATTACK THIS EXISTS TO REFUSE
     *
     * [io.github.steliyanh.eidkit.operations.EIDReader] runs `establishSession`
     * before every operation and runs it WITHOUT the caller's `beforeWriting`
     * check, because at that point the card has returned nothing for a check to
     * inspect. A hostile profile exploited exactly that gap: put a
     * `changeReferenceData` step carrying `${'$'}newPin` into `establishSession`,
     * and a SECOND one into the operation the host actually asked for, so the
     * `NoWriteStepToGuard` validation still accepts the host's callback and the
     * host believes it is guarded. The first write then lands BEFORE the
     * callback ever fires, and throwing from a check cannot undo a command the
     * card has already executed.
     *
     * ## WHY IT IS REFUSED HERE AND NOT GUARDED AT RUN TIME
     *
     * Running `establishSession` under the same barrier was the alternative and
     * it is worse. The barrier's whole content is the snapshot of what the card
     * has returned so far; before session establishment that snapshot is empty,
     * so the check would have nothing to check and the caller would believe
     * otherwise — which is the `NoWriteStepToGuard` defect again, the other way
     * round.
     *
     * "The preamble does not write" is a STRUCTURAL property of a profile, and
     * this loader already refuses a profile whose structure is wrong, in full,
     * before a card is ever touched. A profile that genuinely wants to replace a
     * password writes an operation of its own and gets the barrier that belongs
     * to it.
     *
     * `native` steps are NOT covered, for the reason [ProfileStepKind] gives: a
     * native operation is code the HOST registered and this library cannot see
     * inside it.
     */
    private fun checkSessionEstablishmentWritesNothing(profile: CardProfile) {
        val session = profile.operations[StandardOperation.establishSession] ?: return
        session.steps.forEachIndexed { index, step ->
            if (step.kind.writesToCard) {
                throw ProfileError.InvalidValue(
                    "operations.${StandardOperation.establishSession}.steps[$index].op",
                    "'${step.kind.wireValue}' writes to the card, and session establishment runs " +
                        "before any pre-write check can see what the card returned",
                )
            }
        }
    }

    /** The `error` value that means "the profile names this meaning itself". */
    private const val CUSTOM_MAPPING = "custom"

    /** Operation preconditions are written as `pace:<credential>`. */
    private const val REQUIREMENT_PREFIX = "pace:"

    /** A profile value that begins with this is a name to look up, not data. */
    private const val REFERENCE_PREFIX = "$"

    /**
     * DELIBERATELY UNTYPED, and this platform must not "fix" it either
     * (docs/API-NAMES.md §3.1). This does I/O. "The stream ended early" is not a
     * statement about a card profile, and forcing it into [ProfileError] would
     * mean inventing a case or flattening it into `NotValidJSON`, which would be
     * a lie. [load] taking a `ByteArray`, beside it, IS typed.
     *
     * @throws java.io.IOException from the stream.
     * @throws ProfileError from the parse, unchanged.
     */
    public fun load(stream: InputStream): CardProfile = load(stream.readBytes())

    /**
     * The card profile TEMPLATE that ships with this library — a complete,
     * worked example in which EVERY VALUE IS INVENTED.
     *
     * It used to be empty: nine sections, six of them `{}`, structurally valid
     * and pedagogically worthless. It is now filled in — all four selection
     * modes, a file group, three credentials, both key slots, a wildcard status
     * word and a card-specific one, and full step lists for the five operations
     * this library looks for. `docs/CARD-PROFILE.md` explains it field by field,
     * because JSON has nowhere to put a comment.
     *
     * IT IS THE THING TO COPY, NOT THE THING TO RUN. It describes no card and
     * none of its identifiers belongs to one, so a host that reaches this
     * because it forgot to load its own profile will reach a card and be told
     * the file is not there. **A host can, and should, refuse it at start-up:
     * its `cardIdentifier` is the literal string held in [templateCardIdentifier],
     * which no real profile has any reason to use.** That check is one line and
     * it is the replacement for the inertness the empty version used to give for
     * free — see `docs/CARD-PROFILE.md`, which states it as an instruction
     * rather than leaving it to be inferred.
     *
     * [CardProfile.isTemplate] is still about EMPTINESS and is therefore FALSE
     * for this profile. The two questions are different — "does this describe
     * nothing?" and "is this the shipped example?" — and conflating them was
     * only possible while the shipped example described nothing.
     *
     * DELIBERATELY UNTYPED, for the same reason as [load] above: it reads a
     * resource.
     */
    public fun template(): CardProfile {
        val stream = requireNotNull(CardProfileLoader::class.java.getResourceAsStream(templateResource)) {
            "the template profile is missing from the artifact"
        }
        return stream.use { load(it) }
    }

    /** Exposed so a test can assert the resource is actually packaged. */
    public const val templateResource: String = "/io/github/steliyanh/eidkit/template-profile.json"

    /**
     * The `card.id` the shipped template carries, so a host can refuse it.
     *
     * Public because refusing it is a thing a host is asked to do, and a host
     * asked to compare against a literal it has to copy will eventually copy it
     * wrong. Mirrored on both platforms.
     */
    public const val templateCardIdentifier: String = "template"
}
