/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.profile.CardProfileLoader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * THE SCHEMA AND THE TEMPLATE ARE SHARED ARTEFACTS, NOT ANDROID ONES.
 *
 * Both files are BYTE-IDENTICAL to their counterparts in eidkit-ios, and that is
 * the anti-drift mechanism: a checksum can compare two byte-identical files and
 * cannot compare two nearly-identical ones. If either is edited on one platform
 * only, this test fails and names the file, which forces the edit to become a
 * deliberate two-repository change with a `schemaVersion` bump if the wire
 * format moved.
 *
 * The digests were taken from eidkit-ios on 2026-09-08 at
 *   Schema/card-profile.schema.json
 *   Sources/EIDKit/Resources/template-profile.json
 *   docs/CARD-PROFILE.md
 *
 * THERE ARE THREE ARTEFACTS NOW, NOT TWO. `docs/CARD-PROFILE.md` joined them on
 * 2026-09-08: JSON has no comments, so the template's field-by-field explanation
 * has to travel beside it, and an explanation that drifts from the thing it
 * explains is worse than none. It is pinned for exactly the reason the other two
 * are.
 *
 * ALL THREE DIGESTS MOVED IN THAT REVIEW. The template stopped being empty and
 * became a complete worked example of invented values; the schema grew a
 * `description` on the fields the document explains; the document is new. That
 * is one change to three shared artefacts in one review, which is the shape this
 * test is designed to force.
 *
 * KNOWN WART, TO BE FIXED ON BOTH PLATFORMS IN ONE REVIEW: the `$id` inside the
 * schema names the iOS repository, though the artefact belongs to neither. It
 * was left byte-identical rather than corrected here, because correcting it on
 * one side is exactly the drift this test exists to prevent.
 */
class SharedArtefactParityTest {

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    @Test
    fun theSchemaIsByteIdenticalToTheIOSTwin() {
        val schema = File("../Schema/card-profile.schema.json")
        assertNotNull("the schema must ship in this repository", schema.exists().takeIf { it })
        assertEquals(
            "the JSON Schema no longer matches eidkit-ios. Change it on both platforms in one review.",
            "7d331a0d5e87c2eb2e7654850a44492e72589d43f271b6f0dea35006b04b14b8",
            sha256(schema.readBytes()),
        )
    }

    @Test
    fun theTemplateProfileIsPackagedAndByteIdenticalToTheIOSTwin() {
        val stream = CardProfileLoader::class.java.getResourceAsStream(CardProfileLoader.templateResource)
        assertNotNull(
            "the template profile is not in the artifact; consumer-rules.pro or the resource path is wrong",
            stream,
        )
        val bytes = stream!!.use { it.readBytes() }
        assertEquals(
            "the template profile no longer matches eidkit-ios. Change it on both platforms in one review.",
            "804346a32d27f22bb6402324085a849a15e53a4122abf09f1e4b34c36c15b6a9",
            sha256(bytes),
        )
    }

    /**
     * THE PIN HAS MOVED TWICE, EACH TIME IN THE ONE WAY THIS TEST'S OWN MESSAGE
     * ALLOWS: the artefact was changed on both platforms in one review, and the
     * digest was re-measured from the two copies together after confirming with
     * `cmp` that they matched byte for byte. The invariant this test holds is
     * byte-identity, and byte-identity is exactly what was re-established each
     * time; only the constant that names it moved.
     *
     * FIRST MOVE: the `signChallenge` row began stating the shape the loader
     * enforces — one `hashChallenge` step over the challenge, one producer of the
     * digest key, and a `pso` writing `signedChallenge` that sends it after it
     * exists — because a profile author who read the old row and wrote a profile
     * to it got a load refusal with no idea why.
     *
     * SECOND MOVE, 2026-09-08: the document was DESCRIBING A PREDICATE THAT NO
     * LONGER EXISTED. It said the pre-write check fires "immediately before the
     * first `changeReferenceData` step" and that supplying one for an operation
     * without such a step is refused; the predicate has been
     * `ProfileStepKind.mayMutateCard` since the four-valued `CardMutation`
     * landed, so a `signChallenge` reaching `mse` and `pso` gets a barrier and
     * the old sentence would have told its reader otherwise. A profile author
     * reading a stale rule about when their own check runs is exactly the reader
     * this document exists for. The same edit documents the RETURN-TIME
     * provenance check, which is the other thing an author will meet as a refusal
     * and could not otherwise look up.
     *
     * RE-PINNED AGAIN when the document gained the section then called "The
     * grammar of a reference name". That section is the SINGLE statement of a
     * grammar four source files cite — both loaders and both step interpreters —
     * and it exists because the two platforms' split functions disagreed about
     * empty dotted components, so one profile chose a different resolution
     * branch on each platform. A grammar stated in one document and cited from
     * four places is exactly the kind of shared artefact this pin exists to keep
     * from drifting apart.
     *
     * RE-PINNED A FOURTH TIME, and that section is now "THE GRAMMAR OF A DOTTED
     * NAME" because `schemaVersion` joined it. It had the SAME DEFECT one field
     * earlier and a worse symptom: iOS split the version and discarded empty
     * pieces, Android read up to the first dot, so `".1"` and `"..1"` LOADED AS
     * MAJOR 1 ON iOS AND WERE REFUSED HERE — one profile, opposite verdicts on
     * the two platforms. Rather than open a second section, the existing one was
     * widened to state both of the format's dotted strings, so the format has
     * ONE rule about them and not two. EVERY CASE THE NEW RULE CHANGES IS A
     * NARROWING: a string that loaded on both platforms and meant the same thing
     * on both still loads and still means it, so no profile valid on both
     * platforms changes meaning and no migration is owed. The same edit records
     * what a `cardFileContents` stamp claims — a card file, and NOT a particular
     * one — and whose duty the identity check therefore is; the mechanism itself
     * was not touched.
     */
    @Test
    fun theExplanationIsSharedToo() {
        val document = File("../docs/CARD-PROFILE.md")
        assertNotNull("the profile document must ship in this repository", document.exists().takeIf { it })
        assertEquals(
            "docs/CARD-PROFILE.md no longer matches eidkit-ios. Change it on both platforms in one review.",
            "fbc5942cd8ffcf4d5e9c3b22fac5ac783ca44826a9ee078d2d301b9d69ac791e",
            sha256(document.readBytes()),
        )
    }

    /**
     * **THIS ASSERTION WAS INVERTED, DELIBERATELY, AND THE REASON MATTERS.**
     *
     * It used to require every section of the shipped template to be `{}`, and
     * its comment said: "if a real card profile is ever committed here, this is
     * what says so". The template is now a complete worked example, on the
     * user's own instruction, so that form of the assertion cannot survive.
     *
     * What replaces it is not weaker. THREE controls stand where one did:
     *
     *  1. the SHA-256 pin above, which a smuggled identifier fails immediately
     *     and which cannot be argued with;
     *  2. `tools/no-card-constants.sh`, which scans this file — tracked and
     *     untracked — and forbids the SHAPE of card knowledge, so every value in
     *     the template had to be named in `tools/constants-allowlist.txt` by
     *     exact path and exact value, with a written reason;
     *  3. this test, which now asserts the POSITIVE property the file must have:
     *     it names itself `template`, which is the handle a host is told to
     *     refuse at start-up, and no section of it is empty, which is the
     *     complaint the old version existed to answer.
     */
    @Test
    fun theTemplateNamesItselfAndDescribesNoRealCard() {
        val profile = CardProfileLoader.template()
        assertEquals(
            "the shipped template must name itself, so a host can refuse it at start-up",
            CardProfileLoader.templateCardIdentifier,
            profile.cardIdentifier,
        )
        val text = CardProfileLoader::class.java
            .getResourceAsStream(CardProfileLoader.templateResource)!!
            .use { it.readBytes().decodeToString() }
        for (section in listOf("files", "fileGroups", "credentials", "keys", "statusWords", "operations")) {
            assertEquals(
                "the shipped template must no longer describe an empty $section",
                false,
                Regex("\"$section\"\\s*:\\s*\\{\\s*\\}").containsMatchIn(text),
            )
        }
    }
}
