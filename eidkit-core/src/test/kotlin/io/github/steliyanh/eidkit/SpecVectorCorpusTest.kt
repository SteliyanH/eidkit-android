/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * THE CORPUS IS PINNED BY SHA-256, AND THAT PIN IS THE POINT.
 *
 * `Fixtures/spec-known-answer-vectors.json` is BYTE-IDENTICAL to
 * `eidkit-ios/Tests/EIDKitTests/Fixtures/spec-known-answer-vectors.json`. The two
 * platforms are held to the same 94 vectors, and the mechanism is the one
 * [SharedArtefactParityTest] already uses for the schema and the template: a
 * checksum can compare two byte-identical files and cannot compare two
 * nearly-identical ones.
 *
 * **If a vector ever needs changing, it changes in both repositories or this pin
 * fails. That is the point.** An implementation that disagrees with a vector is
 * wrong until proven otherwise; adjusting the vector to match the code is how a
 * corpus stops being an oracle and becomes a transcript of whatever the code
 * happened to do.
 *
 * The digest was taken from eidkit-ios on 2026-09-07 at
 *   Tests/EIDKitTests/Fixtures/spec-known-answer-vectors.json
 *
 * ## Why the file is not under `eidkit-core/src/`
 *
 * `tools/card-constants.rules` scopes its `unexplainedByteRun` rule to
 * `eidkit-(core|android)/src/`. This file is nothing but published known-answer
 * vectors, and scanning it there produces 668 findings — document edition years,
 * RFC 4493 message and key octets, the ICAO Appendix D transcript — not one of
 * which is a card constant. That is the schema's situation exactly, and it gets
 * the schema's answer, which the rules file states in its own words: the digest
 * pin is the STRONGER control, because a byte-run scan can be argued with and a
 * digest cannot. The file therefore lives beside `Schema/` at the repository
 * root and is put on the test classpath by a `resources.srcDir`.
 */
class SpecVectorCorpusTest {

    /**
     * The pin.
     *
     * A ONE-BIT EDIT ON EITHER SIDE FAILS THIS. There is no need for a separate
     * "proof that it fails on divergence": every other test in the crypto suites
     * reads its expectations THROUGH this file, so a corpus that had drifted
     * would already be a different corpus, and this assertion names it as such
     * before any of them run.
     */
    @Test
    fun theCorpusIsByteIdenticalToTheIOSTwin() {
        assertEquals(
            "the known-answer corpus no longer matches eidkit-ios. " +
                "A vector changes in BOTH repositories in one review, or not at all.",
            "3dd6e6cb8f484538d0191c9b1727243ad9487ce36f7553274ad6768ceba1b462",
            SpecVectors.sha256(SpecVectors.rawBytes()),
        )
    }

    /**
     * The copy on the classpath and the copy in the working tree are the same
     * file.
     *
     * Without this, a stale build directory could keep an old resource alive
     * while the tracked file moved underneath it, and the pin above would be
     * checking the stale one.
     */
    @Test
    fun theClasspathCopyIsTheTrackedFile() {
        val tracked = File("../Fixtures/spec-known-answer-vectors.json")
        assertTrue("the corpus must be tracked at Fixtures/ in the repository root", tracked.exists())
        assertEquals(
            "the corpus on the test classpath is not the one in the working tree",
            SpecVectors.sha256(tracked.readBytes()),
            SpecVectors.sha256(SpecVectors.rawBytes()),
        )
    }

    /**
     * THE SHAPE OF THE CORPUS IS PINNED SEPARATELY FROM ITS BYTES.
     *
     * The digest above would also catch this, but it would not SAY it. A count
     * that dropped because a group was renamed reads, from the digest alone, as
     * "somebody edited the file"; from here it reads as "the aesCmac group has
     * 57 vectors and had 58". The named counts are what the suites below rely on
     * — `SpecVectors.group(name)` throws on an empty group precisely so a
     * renamed group cannot silently become zero coverage.
     */
    @Test
    fun theCorpusHasTheGroupsTheCryptoSuitesRead() {
        val all = SpecVectors.all()
        assertEquals("the corpus is 94 vectors", 94, all.size)
        val counts = all.groupingBy { it.group }.eachCount()
        assertEquals(
            mapOf(
                "aesCmac" to 58,
                "keyDerivation" to 9,
                "aesMode" to 6,
                "secureMessagingAES" to 6,
                "paceAuthenticationToken" to 4,
                "secureMessaging3DES" to 3,
                "paceGenericMapping" to 2,
                "paceKeyAgreement" to 2,
                "curveParameters" to 2,
                "paceNonce" to 1,
                "sendSequenceCounter" to 1,
            ),
            counts,
        )
    }

    /**
     * WHICH GROUPS CARRY INDEPENDENT AUTHORITY, AND WHICH ONE DOES NOT — NAMED,
     * NOT IMPLIED.
     *
     * On iOS, BouncyCastle was a vector GENERATOR in a scratch harness and
     * OpenSSL was the implementation, so a `bouncycastle` vector was an
     * independent oracle there. **Here BouncyCastle is the shipped provider.** A
     * BouncyCastle-generated expectation checked against BouncyCastle-backed
     * code is a self-agreement — it pins the WIRING, the encodings and the
     * argument order, which is real and is most of what these suites are for,
     * but it is not independent evidence that the primitive is right.
     *
     * Ten of the eleven groups contain at least one vector whose authority is a
     * published document: RFC 4493, SP 800-38A, SP 800-38B, ICAO 9303 Appendix
     * D, the TR-03110 worked example or RFC 5639.
     *
     * **`secureMessagingAES` is the one that does not, and the corpus says why
     * in its own `example` field: "no published worked example for AES secure
     * messaging".** It is listed here BY NAME rather than the assertion being
     * softened to nothing, so that a second unanchored group cannot appear
     * quietly. What still carries weight there: the AES-CMAC and AES-CBC
     * primitives underneath it are anchored by SP 800-38A and SP 800-38B, the
     * session keys it uses are the published PACE worked example's, and the
     * counter and data-object encodings are pinned by the published 3DES
     * transcript in `secureMessaging3DES`. What is NOT independently attested is
     * the AES-specific composition itself.
     */
    @Test
    fun onlyTheAESSecureMessagingGroupLacksAPublishedAnchor() {
        val unanchored = SpecVectors.all()
            .groupBy { it.group }
            .filterValues { vectors -> vectors.none { it.isPublished } }
            .keys
            .sorted()
        assertEquals(
            "a group with no published vector is a group checking BouncyCastle against itself. " +
                "If a new one appears here, say so in this test rather than removing the assertion.",
            listOf("secureMessagingAES"),
            unanchored,
        )
    }
}
