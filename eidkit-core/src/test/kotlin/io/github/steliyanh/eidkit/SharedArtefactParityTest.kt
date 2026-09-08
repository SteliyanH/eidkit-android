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
            "012bc488a702058675e528614eb1644419ccc3b94b8fcd47217238a535a46b17",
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
            "8650cb15ef3dd1f1e9dc025234e476985fa226f41279ebcc39c9c2cc7be7c251",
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
