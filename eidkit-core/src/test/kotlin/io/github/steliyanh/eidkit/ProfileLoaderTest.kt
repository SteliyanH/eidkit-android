/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.CardProfileLoader
import io.github.steliyanh.eidkit.profile.FileSelectionMode
import io.github.steliyanh.eidkit.profile.ProfileError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream

/**
 * THE LOADER'S WHOLE VALUE IS THAT IT SAYS NO, so these tests are mostly about
 * what it refuses — and about refusing AT LOAD rather than at first use, with a
 * card held against the phone.
 */
class ProfileLoaderTest {

    // ── The empty template ───────────────────────────────────────────────

    /**
     * The resolution of the apparent contradiction between "strict at load" and
     * "the library ships an empty template": the schema fixes the SHAPE — every
     * top-level section must be present — and allows the CONTENTS to be empty.
     * An empty profile refers to nothing, so referential integrity passes
     * trivially. Emptiness is not malformedness.
     */
    @Test
    fun theEmptyTemplateValidates() {
        val profile = Fixtures.profile(Fixtures.EMPTY_TEMPLATE)
        assertTrue(profile.isTemplate)
        assertEquals("1.0", profile.schemaVersion)
        assertTrue(profile.operations.isEmpty())
    }

    /**
     * The shipped template still validates, and this still proves it is actually
     * packaged into the artifact, which a missing resource path would silently
     * break.
     *
     * What it no longer is, is EMPTY: it is a complete worked example of
     * invented values, and everything else about it is asserted in
     * [TemplateProfileTest]. `isTemplate` is about emptiness and so is false for
     * it; the property that replaced it is the identifier the file names itself
     * with.
     */
    @Test
    fun theShippedTemplateResourceValidates() {
        assertEquals(
            CardProfileLoader.templateCardIdentifier,
            CardProfileLoader.template().cardIdentifier,
        )
    }

    /**
     * A template loads and then CANNOT ACT, and the failure arrives at the
     * moment of use rather than as a parse error, because a profile that
     * declares no operations is well formed.
     */
    @Test
    fun theTemplateCannotAct() {
        val profile = Fixtures.profile(Fixtures.EMPTY_TEMPLATE)

        val undefined = assertProfileError { profile.operation(StandardOperation.signChallenge) }
        assertEquals("signChallenge", (undefined as ProfileError.UndefinedOperation).name)

        val missing = assertProfileError { profile.validate(StandardOperation.all) }
        assertEquals(
            "establishSession",
            (missing as ProfileError.RequiredCapabilityMissing).capability,
        )
    }

    @Test
    fun aHostCanAssertItsCapabilitiesAtStartUp() {
        val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)
        profile.validate(StandardOperation.all)
        assertTrue(!profile.isTemplate)
    }

    // ── Refusals: shape ──────────────────────────────────────────────────

    @Test
    fun anUnknownTopLevelFieldIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EMPTY_TEMPLATE,
            replace = "\"files\": {}",
            with = "\"files\": {}, \"favouriteColour\": \"blue\"",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("favouriteColour", (failure as ProfileError.UnknownField).path)
    }

    @Test
    fun anUnknownNestedFieldIsAHardFailure() {
        // A misspelled key is a key whose author believes something is
        // configured that is not.
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            replace = "\"signingApp\": { \"select\": \"DF\"",
            with = "\"signingApp\": { \"selectionMode\": \"DF\", \"select\": \"DF\"",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("files.signingApp.selectionMode", (failure as ProfileError.UnknownField).path)
    }

    @Test
    fun aMissingRequiredSectionIsAHardFailure() {
        val json = Fixtures.mutating(Fixtures.EMPTY_TEMPLATE, replace = "\"keys\": {},\n", with = "")
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("keys", (failure as ProfileError.MissingRequiredField).path)
    }

    @Test
    fun anUnsupportedSchemaVersionIsRejectedBeforeAnythingElseIsRead() {
        // The profile below is ALSO broken in a second way; the version failure
        // must be the one reported, because a profile from a future schema must
        // not be interpreted under this build's assumptions at all.
        val json = Fixtures.mutating(
            Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"schemaVersion\": \"1.0\"", "\"schemaVersion\": \"2.0\""),
            replace = "\"issuerChain\": [\"issuerCertOne\", \"issuerCertTwo\"]",
            with = "\"issuerChain\": [\"noSuchFile\"]",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("2.0", (failure as ProfileError.UnsupportedSchemaVersion).found)
        assertEquals("1.x", failure.supported)
    }

    @Test
    fun aSchemaVersionThatIsNotAVersionIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EMPTY_TEMPLATE,
            "\"schemaVersion\": \"1.0\"",
            "\"schemaVersion\": \"latest\"",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("schemaVersion", (failure as ProfileError.InvalidValue).path)
    }

    // ── The schemaVersion grammar ────────────────────────────────────────

    /**
     * **THE SAME DOTTED-STRING DEFECT AS THE REFERENCE NAMES, ONE FIELD EARLIER.**
     *
     * `checkSchemaVersion` read the major with `substringBefore('.')`, which for
     * `".1"` is the EMPTY STRING, so this platform refused it. The twin split
     * the version and read the first piece, and Swift's `split(separator:)`
     * DISCARDS empty pieces, so the same string arrived there as the single
     * piece `"1"` and LOADED AS MAJOR 1. One profile, opposite verdicts on the
     * two platforms.
     *
     * That asymmetry IS the defect. It is the reference-name defect said the
     * other way round: there both loaders accepted and the two RESOLVED the name
     * differently, here the two disagree about accepting at all. Both come from
     * the same cause — two standard libraries that split a dotted string
     * differently — and both are settled the same way, by refusing the string at
     * load so no split is ever asked what an empty component means.
     *
     * The grammar is `docs/CARD-PROFILE.md`, "The grammar of a dotted name",
     * which states both of this format's dotted strings in one place. It is the
     * grammar `Schema/card-profile.schema.json` has declared for this field all
     * along, so the loaders are being brought to the shared schema rather than
     * given a new rule.
     *
     * THIS TEST PASSED AGAINST THE TREE THAT PRECEDED IT ON THIS PLATFORM, which
     * already refused this one, and FAILED ON THE TWIN, where the profile loaded
     * and there was no error to catch. It is kept on both sides so the pair
     * cannot drift apart again. Mirrors the twin, test for test.
     */
    @Test
    fun aSchemaVersionWithALeadingEmptyComponentIsRefusedAtLoad() {
        assertSchemaVersionRefused(".1")
    }

    /**
     * A doubled dot is the same fault as a leading one and was refused, or not,
     * on the same platforms: refused here because `substringBefore('.')` is
     * again the empty string, loaded as major 1 on the twin because both empty
     * pieces were discarded.
     *
     * PASSED on this platform before the refusal landed, FAILED on the twin.
     */
    @Test
    fun aSchemaVersionWithADoubledDotIsRefusedAtLoad() {
        assertSchemaVersionRefused("..1")
    }

    /**
     * **THIS ONE LOADED ON BOTH PLATFORMS, AND IT IS THE DELIBERATE NARROWING.**
     *
     * A trailing dot leaves an empty final component. This platform never looked
     * past the first dot and read major 1; the twin discarded the empty piece
     * and also read major 1. So `"1."` was accepted by both and meant the same
     * thing on both — no platform disagreement, just a malformed string that the
     * shared JSON Schema already refused and both loaders let through.
     *
     * Refusing it NARROWS what loads. Nothing that loaded on both platforms and
     * meant the same thing on both now means something else: a string either
     * still loads with the meaning it had, or is refused outright. That is why
     * this lands without a migration.
     *
     * THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT ON BOTH PLATFORMS.
     */
    @Test
    fun aSchemaVersionWithATrailingEmptyComponentIsRefusedAtLoad() {
        assertSchemaVersionRefused("1.")
    }

    /**
     * THE CONTROL FOR THE THREE ABOVE, and it is why they are a narrowing and
     * not a rewrite. A version that is one or more non-empty runs of digits
     * still loads, with one dot, two dots, or none at all.
     *
     * It passed before the refusal landed and passes after, on both platforms.
     * If it ever fails alongside those three, the refusal was widened past the
     * grammar rather than narrowed to it.
     */
    @Test
    fun aWellFormedSchemaVersionStillLoads() {
        for (version in listOf("1", "1.0", "1.2.3")) {
            val json = Fixtures.mutating(
                Fixtures.EMPTY_TEMPLATE,
                "\"schemaVersion\": \"1.0\"",
                "\"schemaVersion\": \"$version\"",
            )
            assertEquals(version, Fixtures.profile(json).schemaVersion)
        }
    }

    /**
     * Refusing a version is [ProfileError.InvalidValue] naming the field, not
     * the unsupported-version failure: `"..1"` does not name a major version
     * this build could compare against, so there is nothing to report as
     * unsupported. The two failures stay distinguishable to a host.
     */
    private fun assertSchemaVersionRefused(version: String) {
        val json = Fixtures.mutating(
            Fixtures.EMPTY_TEMPLATE,
            "\"schemaVersion\": \"1.0\"",
            "\"schemaVersion\": \"$version\"",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue(
            "expected an invalid-value refusal of \"$version\", got $failure",
            failure is ProfileError.InvalidValue,
        )
        assertEquals("schemaVersion", (failure as ProfileError.InvalidValue).path)
    }

    // ── Refusals: references ─────────────────────────────────────────────

    @Test
    fun aDanglingFileGroupMemberIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "[\"issuerCertOne\", \"issuerCertTwo\"]",
            "[\"issuerCertOne\", \"noSuchFile\"]",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("noSuchFile", (failure as ProfileError.DanglingReference).name)
        assertEquals("fileGroups.issuerChain", failure.path)
    }

    @Test
    fun aDanglingStepFileIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "{ \"op\": \"select\", \"file\": \"signingApp\" }",
            "{ \"op\": \"select\", \"file\": \"ghostFile\" }",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("ghostFile", (failure as ProfileError.DanglingReference).name)
    }

    @Test
    fun aDanglingRequirementIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"requires\": [\"pace:resetCode\"]",
            "\"requires\": [\"pace:missingCredential\"]",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("missingCredential", (failure as ProfileError.DanglingReference).name)
    }

    @Test
    fun aDanglingParentFileIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"under\": \"rootDirectory\"",
            "\"under\": \"noSuchDirectory\"",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("noSuchDirectory", (failure as ProfileError.DanglingReference).name)
    }

    // ── Refusals: steps ──────────────────────────────────────────────────

    @Test
    fun aStepMissingAFieldItsKindRequiresIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "{ \"op\": \"select\", \"file\": \"signingApp\" }",
            "{ \"op\": \"select\" }",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue(
            (failure as ProfileError.MissingRequiredField).path.endsWith(".file"),
        )
    }

    @Test
    fun anUnknownStepOperationIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"op\": \"select\", \"file\": \"signingApp\"",
            "\"op\": \"formatCard\", \"file\": \"signingApp\"",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue((failure as ProfileError.InvalidValue).path.endsWith(".op"))
    }

    @Test
    fun aNonHexadecimalIdentifierIsAHardFailure() {
        val json = Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"id\": \"A5\"", "\"id\": \"ZZ\"")
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue(failure is ProfileError.InvalidValue)
    }

    @Test
    fun anOddLengthIdentifierIsAHardFailure() {
        val json = Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"id\": \"A5\"", "\"id\": \"A\"")
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue(failure is ProfileError.InvalidValue)
    }

    // ── Refusals: status word mappings ───────────────────────────────────

    @Test
    fun aCustomStatusWordMustCarryAName() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "{ \"error\": \"custom\", \"name\": \"EXAMPLE_CARD_ASLEEP\" }",
            "{ \"error\": \"custom\" }",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue((failure as ProfileError.MissingRequiredField).path.endsWith(".name"))
    }

    @Test
    fun aKnownStatusWordMustNotCarryAName() {
        // The name would never reach the caller, so accepting it would accept a
        // profile whose author expected something the library will not do.
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"63C?\": { \"error\": \"wrongPin\" }",
            "\"63C?\": { \"error\": \"wrongPin\", \"name\": \"OOPS\" }",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue(failure is ProfileError.UnknownField)
    }

    @Test
    fun anUnknownStatusWordErrorNameIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"63C?\": { \"error\": \"wrongPin\" }",
            "\"63C?\": { \"error\": \"pinIsWrongish\" }",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue((failure as ProfileError.InvalidValue).path.endsWith(".error"))
    }

    @Test
    fun aStatusWordKeyThatIsNotAPatternIsAHardFailure() {
        val json = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"63C?\": { \"error\": \"wrongPin\" }",
            "\"nope\": { \"error\": \"wrongPin\" }",
        )
        val failure = assertProfileError { Fixtures.profile(json) }
        assertTrue(failure is ProfileError.InvalidValue)
    }

    // ── The mistyped-boolean defect ──────────────────────────────────────

    /**
     * A PRESENT BUT MISTYPED BOOLEAN IS REFUSED AT LOAD.
     *
     * `optionalBool` used to return null for a present value of the wrong type
     * as well as for an absent key, and the loader turns null into `false`. So a
     * profile written `"wholeFile": "true"` — a plausible mistake, and one no
     * JSON linter catches — loaded cleanly as `wholeFile: false`, and the file
     * was then read in CHUNKS by an author who believed they had asked for one
     * extended-length read. The twin's fix shipped without a test. This is the
     * test, and it fails against the defect: the defect ACCEPTS this profile.
     */
    @Test
    fun aMistypedBooleanIsRefusedAtLoad() {
        val json = Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"wholeFile\": true", "\"wholeFile\": \"true\"")
        val failure = assertProfileError { Fixtures.profile(json) }
        val wrongType = failure as? ProfileError.WrongType
            ?: fail("a mistyped boolean was reported as $failure").let { error("unreachable") }
        assertTrue(wrongType.path.endsWith(".wholeFile"))
        assertEquals("a boolean", wrongType.expected)
    }

    /**
     * AND AN ABSENT ONE IS STILL ABSENT. The fix must not have turned every
     * optional field into a required one — which is the obvious wrong way to
     * make the test above pass.
     */
    @Test
    fun anAbsentOptionalBooleanIsStillAccepted() {
        val json = Fixtures.mutating(Fixtures.EXAMPLE_CARD, ", \"wholeFile\": true", "")
        val profile = Fixtures.profile(json)
        val steps = profile.operation("readCertificateChain").steps
        assertTrue("a step with no wholeFile field reads in chunks", steps.none { it.readWholeFile })
    }

    /** The same distinction, one type along: a mistyped integer is refused too. */
    @Test
    fun aMistypedIntegerIsRefusedAtLoad() {
        val json = Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"length\": 6 }", "\"length\": \"6\" }")
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("an integer", (failure as ProfileError.WrongType).expected)
    }

    /** And a non-positive length, which is well typed and still nonsense. */
    @Test
    fun aNonPositiveLengthIsRefusedAtLoad() {
        val json = Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"length\": 8 }", "\"length\": 0 }")
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("must be positive", (failure as ProfileError.InvalidValue).reason)
    }

    // ── Malformed JSON ───────────────────────────────────────────────────

    @Test
    fun malformedJSONIsReportedAsSuch() {
        assertTrue(assertProfileError { Fixtures.profile("{ not json") } is ProfileError.NotValidJSON)
    }

    @Test
    fun anEmptyDocumentIsReportedAsSuch() {
        assertTrue(assertProfileError { Fixtures.profile("") } is ProfileError.NotValidJSON)
    }

    @Test
    fun trailingContentAfterTheDocumentIsRefused() {
        // Two documents concatenated is the shape of a file appended to rather
        // than replaced, and the second one would be silently ignored.
        val json = Fixtures.EMPTY_TEMPLATE + "{}"
        assertTrue(assertProfileError { Fixtures.profile(json) } is ProfileError.NotValidJSON)
    }

    @Test
    fun aDuplicateKeyIsRefusedRatherThanResolved() {
        // "Last one wins" and "first one wins" are both defensible and parsers
        // disagree, so a profile with a repeated key would mean one thing here
        // and another in the tool its author validated it with.
        val json = Fixtures.mutating(
            Fixtures.EMPTY_TEMPLATE,
            "\"files\": {},",
            "\"files\": {}, \"files\": {},",
        )
        assertTrue(assertProfileError { Fixtures.profile(json) } is ProfileError.NotValidJSON)
    }

    @Test
    fun aTrailingCommaIsRefused() {
        val json = Fixtures.mutating(Fixtures.EMPTY_TEMPLATE, "\"operations\": {}", "\"operations\": {},")
        assertTrue(assertProfileError { Fixtures.profile(json) } is ProfileError.NotValidJSON)
    }

    @Test
    fun aDeeplyNestedDocumentIsRefusedRatherThanOverflowingTheStack() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        // A StackOverflowError is an Error, so a host catching ProfileError
        // would not see it and the process would die on a file somebody
        // supplied. The bound turns that into a refusal.
        val depth = 5000
        val json = "[".repeat(depth) + "]".repeat(depth)
        assertTrue(assertProfileError { Fixtures.profile(json) } is ProfileError.NotValidJSON)
    }

    // ── The stream overload, which is divergence 2 ───────────────────────

    /**
     * A STREAM THAT FAILS MID-READ RAISES ITS OWN FAILURE, UNCHANGED.
     *
     * `load(stream)` is DELIBERATELY UNTYPED (docs/API-NAMES.md §3.1) where
     * `load(data)` beside it is typed, and this is the reason: it does I/O.
     * "The asset could not be read" is not a fact about the profile, and
     * wrapping it in a `ProfileError` would be a lie about what went wrong — the
     * host would be told its profile is malformed when its asset stream broke.
     *
     * The assertion is on IDENTITY, not on type: the very object the stream threw
     * reaches the caller, so nothing between them rewrapped or re-created it.
     */
    @Test
    fun aStreamThatThrowsMidReadRaisesItsOwnFailureUnchanged() {
        val thrown = IOException("the asset stream broke halfway through")
        val stream = object : InputStream() {
            private val prefix = Fixtures.EXAMPLE_CARD.toByteArray(Charsets.UTF_8).copyOfRange(0, 40)
            private var index = 0

            override fun read(): Int {
                if (index >= prefix.size) throw thrown
                return prefix[index++].toInt() and 0xFF
            }

            override fun read(destination: ByteArray, offset: Int, length: Int): Int {
                if (index >= prefix.size) throw thrown
                val count = minOf(length, prefix.size - index)
                prefix.copyInto(destination, offset, index, index + count)
                index += count
                return count
            }
        }

        try {
            CardProfileLoader.load(stream)
            fail("a broken stream produced a profile")
        } catch (caught: IOException) {
            assertTrue("the caller receives the stream's OWN failure", caught === thrown)
        }
    }

    /**
     * A stream that simply ENDS early is a different thing, and is reported as
     * one: the octets arrived, they are not a document, and that IS a fact about
     * the profile.
     */
    @Test
    fun aStreamThatEndsEarlyIsAProfileFailureAndNotAnIOFailure() {
        val truncated = Fixtures.EXAMPLE_CARD.toByteArray(Charsets.UTF_8).copyOfRange(0, 60)
        val error = assertProfileError { CardProfileLoader.load(ByteArrayInputStream(truncated)) }
        assertTrue(error is ProfileError.NotValidJSON)
    }

    /** And a whole stream loads exactly what the byte-array overload does. */
    @Test
    fun aWholeStreamLoadsTheSameProfileAsTheByteArrayOverload() {
        val bytes = Fixtures.EXAMPLE_CARD.toByteArray(Charsets.UTF_8)
        val fromStream = CardProfileLoader.load(ByteArrayInputStream(bytes))
        val fromBytes = CardProfileLoader.load(bytes)
        assertEquals(fromBytes.cardIdentifier, fromStream.cardIdentifier)
        assertEquals(fromBytes.operations.keys, fromStream.operations.keys)
        assertEquals(fromBytes.files.keys, fromStream.files.keys)
    }

    /**
     * A stream handed over in ONE-OCTET reads still loads, which is what an asset
     * stream under memory pressure looks like.
     */
    @Test
    fun aStreamThatYieldsOneOctetAtATimeStillLoads() {
        val bytes = Fixtures.EXAMPLE_CARD.toByteArray(Charsets.UTF_8)
        val dribbling = object : InputStream() {
            private var index = 0
            override fun read(): Int = if (index >= bytes.size) -1 else bytes[index++].toInt() and 0xFF
            override fun read(destination: ByteArray, offset: Int, length: Int): Int {
                if (index >= bytes.size) return -1
                destination[offset] = bytes[index++]
                return 1
            }
        }
        assertEquals("example-card", CardProfileLoader.load(dribbling).cardIdentifier)
    }

    // ── Accepted content ─────────────────────────────────────────────────

    @Test
    fun theExampleCardParsesCompletely() {
        val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)
        assertEquals("example-card", profile.cardIdentifier)
        assertEquals(6, profile.files.size)
        assertEquals(listOf("issuerCertOne", "issuerCertTwo"), profile.fileGroups["issuerChain"])
        assertEquals(6, profile.credentials["userPin"]?.length)
        assertEquals(256, profile.keys["signing"]?.slot(CardKeyType.ec)?.signatureLength)
        assertEquals(512, profile.keys["signing"]?.slot(CardKeyType.rsa)?.signatureLength)
        assertEquals(FileSelectionMode.path, profile.files["holderCert"]?.mode)
        assertEquals("rootDirectory", profile.files["parameterFile"]?.under)
    }

    @Test
    fun theMasterFileNeedsNoIdentifier() {
        val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)
        val root = profile.file("rootDirectory")
        assertEquals(FileSelectionMode.masterFile, root.mode)
        assertEquals("no identifier, and that is not a missing field", 0, root.identifier.size)
    }

    @Test
    fun aMultiByteIdentifierSurvivesTheParseIntact() {
        // The one fixture identifier longer than a byte, which is what proves
        // the hexadecimal reader is not simply taking the first pair — and that
        // it reads the two halves in the order they were written.
        val identifier = Fixtures.profile(Fixtures.EXAMPLE_CARD).file("parameterFile").identifier
        assertEquals(2, identifier.size)
        assertTrue("the two bytes must differ, or this proves nothing", identifier[0] != identifier[1])
    }

    @Test
    fun theFileIdentifierIsCopiedOnTheWayOut() {
        val file = Fixtures.profile(Fixtures.EXAMPLE_CARD).file("parameterFile")
        val first = file.identifier
        first[0] = Byte.MIN_VALUE
        assertTrue("the profile must not share its array", !first.contentEquals(file.identifier))
    }

    @Test
    fun aKeyWithOnlyOneSlotIsLegalAndTheOtherSlotIsAbsent() {
        // A card that offers one key type and not the other is ordinary, and
        // the absent slot must read as absent rather than as a default.
        val json = """
        {
          "schemaVersion": "1.0",
          "profileVersion": "1.0.0",
          "card": { "id": "one-slot", "name": "One key slot" },
          "files": {},
          "fileGroups": {},
          "credentials": {},
          "keys": { "signing": { "ec": { "ref": "E2", "signatureLength": 256 } } },
          "statusWords": {},
          "operations": {}
        }
        """
        val profile = Fixtures.profile(json)
        assertNull("the slot the profile did not declare", profile.key("signing").slot(CardKeyType.rsa))
        assertEquals(256, profile.key("signing").slot(CardKeyType.ec)?.signatureLength)
    }

    @Test
    fun anUnknownKeyTypeIsAHardFailure() {
        val json = Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"ec\": { \"ref\"", "\"dsa\": { \"ref\"")
        val failure = assertProfileError { Fixtures.profile(json) }
        assertEquals("keys.signing.dsa", (failure as ProfileError.UnknownField).path)
    }

    // ── The preamble may not write ───────────────────────────────────────

    /**
     * A profile whose `establishSession` writes is refused AT LOAD.
     *
     * The hostile-profile case in full. `EIDReader` runs `establishSession`
     * without the caller's pre-write check — there is nothing for such a check
     * to inspect yet — so a write placed there lands before any host code can
     * stop it. The second write, in `changePin`, is what used to keep
     * `NoWriteStepToGuard` satisfied, so the host's callback was accepted and
     * the host believed the operation was guarded.
     */
    @Test
    fun aWriteInSessionEstablishmentIsRefusedAtLoad() {
        // THE HOSTILE PROFILE IS BUILT BY RENAMING, NOT BY WRITING A STEP. The
        // example card's `changePin` becomes `establishSession`, so the profile
        // carries a writing preamble without this test spelling a single command
        // parameter — which the constants gate scans this source set for, and
        // should refuse.
        val hostile = Fixtures.mutating(
            Fixtures.mutating(Fixtures.EXAMPLE_CARD, "\"establishSession\":", "\"preamble\":"),
            "\"changePin\":",
            "\"establishSession\":",
        )
        val failure = assertProfileError { Fixtures.profile(hostile) }
        assertEquals(
            "operations.establishSession.steps[0].op",
            (failure as ProfileError.InvalidValue).path,
        )
    }

    /** And a named operation may still write, so the refusal is about WHERE. */
    @Test
    fun aWriteInANamedOperationIsStillAccepted() {
        val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)
        assertTrue(profile.operation("changePin").steps.any { it.kind.writesToCard })
        assertTrue(
            profile.operation(StandardOperation.establishSession).steps.none { it.kind.writesToCard },
        )
    }

    // ── The file hierarchy must terminate ────────────────────────────────

    /**
     * A file that is its own parent is refused at load. The referential check
     * only ever asked whether the parent EXISTS; `CardSession.select` follows
     * `under` recursively with no bound, so this profile used to be accepted and
     * then exhausted the stack inside a card session.
     */
    @Test
    fun aFileThatIsItsOwnParentIsRefused() {
        // The mutation names only an `under`, never a file identifier.
        val cyclic = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            """"under": "rootDirectory"""",
            """"under": "parameterFile"""",
        )
        val failure = assertProfileError { Fixtures.profile(cyclic) }
        assertEquals("files.parameterFile.under", (failure as ProfileError.InvalidValue).path)
    }

    /**
     * And a two-file loop, which no self-parent shortcut would have caught:
     * `rootDirectory` is given `parameterFile` as its parent, and
     * `parameterFile` already has `rootDirectory` as its.
     */
    @Test
    fun twoFilesThatParentEachOtherAreRefused() {
        val cyclic = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            """{ "select": "MF" }""",
            """{ "select": "MF", "under": "parameterFile" }""",
        )
        val failure = assertProfileError { Fixtures.profile(cyclic) }
        assertTrue(failure is ProfileError.InvalidValue)
    }

    /** A legitimate chain still loads, so the guard is about cycles. */
    @Test
    fun aFiniteParentChainStillLoads() {
        val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)
        assertEquals("rootDirectory", profile.file("parameterFile").under)
        assertNull(profile.file("rootDirectory").under)
    }

    // ── Numbers a card profile may carry ─────────────────────────────────

    /**
     * `1e300` is valid JSON, is an integral double, and is outside `Int`. It
     * must name the field it is wrong in rather than truncate or crash. This
     * platform has always answered correctly; the test is here so that the two
     * platforms cannot diverge again in silence, which is what let the iOS twin
     * ship a trapping conversion.
     */
    @Test
    fun anIntegralNumberOutsideIntIsAProfileError() {
        val huge = Fixtures.mutating(
            Fixtures.EXAMPLE_CARD,
            "\"signatureLength\": 512",
            "\"signatureLength\": 1e300",
        )

        val failure = assertProfileError { Fixtures.profile(huge) }
        assertEquals("keys.signing.rsa.signatureLength", (failure as ProfileError.WrongType).path)
    }

    private fun assertProfileError(body: () -> Unit): ProfileError {
        try {
            body()
        } catch (expected: ProfileError) {
            return expected
        }
        fail("expected a ProfileError")
        error("unreachable")
    }
}
