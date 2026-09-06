/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit

import io.github.eidkit.profile.CardProfileLoader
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
 * The digests were taken from eidkit-ios on 2026-09-07 at
 *   Schema/card-profile.schema.json
 *   Sources/EIDKit/Resources/template-profile.json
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
            "7635d5e80bbc57409833c8afb98be0086e1abe8272320e222e287a4bb37c2839",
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
            "d30dd79fc65f97fc9fb70ab39be2e42f1b7c00c776f42c62824a78c3b09d03bc",
            sha256(bytes),
        )
    }

    @Test
    fun theTemplateDescribesNoCard() {
        // The whole positioning of this library in one assertion: the shipped
        // template validates structurally and describes NOTHING. If a real card
        // profile is ever committed here, this is what says so.
        val text = CardProfileLoader::class.java
            .getResourceAsStream(CardProfileLoader.templateResource)!!
            .use { it.readBytes().decodeToString() }
        for (section in listOf("files", "fileGroups", "credentials", "keys", "statusWords", "operations")) {
            assertEquals(
                "the shipped template must describe no $section",
                true,
                Regex("\"$section\"\\s*:\\s*\\{\\s*\\}").containsMatchIn(text),
            )
        }
    }
}
