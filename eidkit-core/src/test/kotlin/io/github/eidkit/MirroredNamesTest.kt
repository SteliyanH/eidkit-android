/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit

import io.github.eidkit.core.PACEStep
import io.github.eidkit.core.StatusWord
import io.github.eidkit.operations.ContextKey
import io.github.eidkit.operations.NativeOperationName
import io.github.eidkit.operations.StandardOperation
import io.github.eidkit.profile.CardKeyType
import io.github.eidkit.profile.CredentialKind
import io.github.eidkit.profile.FileSelectionMode
import io.github.eidkit.profile.ProfileStepKind
import io.github.eidkit.profile.StatusWordMapping
import io.github.eidkit.protocols.HashAlgorithm
import io.github.eidkit.protocols.PACEMappingType
import io.github.eidkit.protocols.SecureMessagingAlgorithm
import io.github.eidkit.protocols.SecureMessagingSessionKeyGenerator
import io.github.eidkit.session.CardSessionStatus
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * DIVERGENCE IS MEANT TO BE A BUILD FAILURE RATHER THAN A FIELD BUG.
 *
 * docs/API-NAMES.md is a binding contract, and a contract nothing checks is a
 * document. These assertions pin the names and the wire values that must be
 * identical to eidkit-ios. Renaming one here without renaming it there breaks
 * this test and names the type.
 *
 * The enum entries below are `lowerCamelCase` and not `SCREAMING_SNAKE_CASE`,
 * against Kotlin convention and on purpose (docs/API-NAMES.md rule 3): an entry
 * name that differs between platforms is one somebody will mistranslate.
 */
class MirroredNamesTest {

    @Test
    fun cardSessionStatusHasExactlyTwoCases() {
        // MIRROR THE SUBTRACTION. `waitingForCard`, `connected`, `writingCard`,
        // `success` and `failed` were REMOVED on both platforms. A case a host
        // can exhaust over but never receive is a promise the library does not
        // keep. If a sixth ever appears here it must appear on iOS in the same
        // review.
        val cases = CardSessionStatus::class.sealedSubclasses.mapNotNull { it.simpleName }.sorted()
        assertEquals(listOf("EstablishingSecureChannel", "Running"), cases)
    }

    @Test
    fun theStatusIsRunningAnOperationAndNotAReadWritePair() {
        // The library CANNOT know whether a profile-defined operation writes.
        val status = CardSessionStatus.Running("anOperationTheLibraryHasNeverHeardOf")
        assertEquals("anOperationTheLibraryHasNeverHeardOf", status.operation)
    }

    @Test
    fun profileWireFormatIsIdenticalByDefinition() {
        assertEquals(listOf("MF", "FID", "DF", "PATH"), FileSelectionMode.entries.map { it.wireValue })
        assertEquals(listOf("PACE"), CredentialKind.entries.map { it.wireValue })
        assertEquals(listOf("rsa", "ec"), CardKeyType.entries.map { it.wireValue })
        assertEquals(
            listOf(
                "select",
                "readBinary",
                "mse",
                "generalAuthenticate",
                "verify",
                "changeReferenceData",
                "pso",
                "native",
            ),
            ProfileStepKind.entries.map { it.wireValue },
        )
        assertEquals(
            listOf(
                "wrongPin",
                "authenticationMethodBlocked",
                "conditionsOfUseNotSatisfied",
                "securityStatusNotSatisfied",
                "fileNotFound",
                "verificationFailed",
            ),
            StatusWordMapping.KnownError.entries.map { it.wireValue },
        )
    }

    @Test
    fun cardKeyTypeCarriesNoByteValue() {
        // Which reference byte identifies an RSA or an EC key is CARD KNOWLEDGE
        // and lives in the profile's `keys` section. The predecessors put it in
        // the enum's raw value and then hard-coded one of the two.
        val declared = CardKeyType::class.java.declaredFields
            .map { it.name }
            .filterNot { it.startsWith("$") || it == "Companion" }
            .sorted()
        assertEquals(
            "CardKeyType must carry the wire string and nothing else — no reference byte",
            listOf("ec", "rsa", "wireValue"),
            declared,
        )
    }

    @Test
    fun operationAndContextNamesAreWireFormat() {
        assertEquals(
            listOf("establishSession", "signChallenge", "changePin", "unblockCard", "readCertificateChain"),
            StandardOperation.all,
        )
        assertEquals(listOf("parseCardAccess", "pace", "hashChallenge"), NativeOperationName.all)
        assertEquals("can", ContextKey.can)
        assertEquals("newPin", ContextKey.newPin)
        assertEquals("hashedChallenge", ContextKey.hashedChallenge)
        assertEquals("certificateChain", ContextKey.certificateChain)
    }

    @Test
    fun protocolEngineEnumsMirrorTheContract() {
        assertEquals(listOf("gm", "im", "cam"), PACEMappingType.entries.map { it.name })
        assertEquals(listOf("sha1", "sha256", "sha384", "sha512"), HashAlgorithm.entries.map { it.name })
        assertEquals(listOf("des", "aes"), SecureMessagingAlgorithm.entries.map { it.name })
        assertEquals(
            listOf("encryption", "mac", "pace"),
            SecureMessagingSessionKeyGenerator.Mode.entries.map { it.name },
        )
        assertEquals(
            listOf(
                "setAuthenticationTemplate",
                "encryptedNonce",
                "mapNonce",
                "keyExchange",
                "keyAgreement",
                "completion",
            ),
            PACEStep.entries.map { it.name },
        )
    }

    @Test
    fun statusWordRendersTheWayBothPlatformsRenderIt() {
        // spec-cite ISO 7816-4 §5.1.3 — normal processing.
        assertEquals("9000", StatusWord.success.hexString)
        assertEquals(0x9000, StatusWord.success.value)
        // spec-cite ISO 7816-4 §5.1.3 — the two the transport decorators react to.
        assertEquals(true, StatusWord(0x6100).hasMoreDataAvailable)
        assertEquals(true, StatusWord(0x6C1F).indicatesWrongLength)
        assertEquals(false, StatusWord(0x6100).isSuccess)
    }
}
