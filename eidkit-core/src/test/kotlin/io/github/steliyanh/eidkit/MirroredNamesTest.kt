/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.PACEStep
import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.NativeOperationName
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.CardProfileLoader
import io.github.steliyanh.eidkit.profile.CredentialKind
import io.github.steliyanh.eidkit.profile.FileSelectionMode
import io.github.steliyanh.eidkit.profile.PreWriteCheck
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.ProfileStepKind
import io.github.steliyanh.eidkit.profile.StatusWordMapping
import io.github.steliyanh.eidkit.profile.ValueProvenance
import io.github.steliyanh.eidkit.protocols.HashAlgorithm
import io.github.steliyanh.eidkit.protocols.PACEMappingType
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.protocols.SecureMessagingSessionKeyGenerator
import io.github.steliyanh.eidkit.protocols.SigningDigest
import io.github.steliyanh.eidkit.session.CardSessionStatus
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

    /**
     * `TransportError` IS THE TWIN'S TWELVE, PLUS EXACTLY ONE ANDROID-ONLY CASE.
     *
     * The contract (docs/API-NAMES.md §3) names twelve cases and they are
     * identical on both platforms. `ProtocolViolation` is the THIRTEENTH here and
     * is **deliberately platform-specific**, recorded as such in both manifests:
     * USB CCID is an Android-only capability and CCID is a framing protocol this
     * library SPEAKS, so this platform has real sites where the READER — not the
     * card — contradicts the specification, and can say which field disagreed.
     *
     * **THE TWIN MUST NOT MIRROR IT.** CoreNFC returns a decoded
     * `(Data, UInt8, UInt8)`; the ISO 14443-4 framing, block numbering, chaining
     * and waiting-time extension happen below a closed API, so no iOS code
     * inspects a frame and there is no site that could raise this with a reason.
     * Adding it there would be a case a host can switch over and never receive —
     * exactly what the five deleted `CardSessionStatus` cases were, and this
     * project deleted those rather than keep a promise it does not keep.
     *
     * A FOURTEENTH CASE, OR A SECOND PLATFORM-SPECIFIC ONE, IS A CROSS-REPOSITORY
     * REVIEW. This test is what makes that unavoidable rather than optional.
     */
    @Test
    fun transportErrorIsTheTwinsTwelveCasesPlusOneAndroidOnlyCase() {
        val cases = TransportError::class.sealedSubclasses.mapNotNull { it.simpleName }.sorted()
        val shared = listOf(
            "Cancelled",
            "CommandTooLong",
            "CommunicationFailed",
            "ConnectionLost",
            "GetResponseChainTooLong",
            "MalformedCommand",
            "MoreThanOneCardFound",
            "NotConnected",
            "ReadingUnavailable",
            "SessionAlreadyInProgress",
            "TruncatedResponse",
            "UnsupportedCard",
        )
        val androidOnly = listOf("ProtocolViolation")
        assertEquals(
            "TransportError changed; the twelve shared cases are a cross-repository contract",
            (shared + androidOnly).sorted(),
            cases,
        )
        assertEquals("the twin's case count is twelve and must stay twelve", 12, shared.size)
        assertEquals("exactly one case is platform-specific, and it is recorded in both manifests", 1, androidOnly.size)
    }

    /**
     * The Android-only case CARRIES A REASON, and that is the whole of why it
     * exists. A reasonless thirteenth case would be `CommunicationFailed` under a
     * longer name.
     */
    @Test
    fun theAndroidOnlyCaseCarriesAReasonAndNotJustAName() {
        val violation = TransportError.ProtocolViolation("the reader answered for slot 5, not slot 1")
        assertEquals("the reader answered for slot 5, not slot 1", violation.reason)
        assertEquals(
            "the message must carry the reason, so a log line that prints the exception says what happened",
            "the reader violated the CCID protocol: the reader answered for slot 5, not slot 1",
            violation.message,
        )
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
        // SHA-1 IS ABSENT ON PURPOSE AND ITS ABSENCE IS THE MIRROR CONTRACT.
        // `SigningDigest` is what a caller may ask a card to sign under, and the
        // floor is the type rather than a check — see the type's own KDoc. An
        // entry added on one platform and not the other would be a host that
        // cannot express on one what it expressed on the other.
        assertEquals(listOf("sha256", "sha384", "sha512"), SigningDigest.entries.map { it.name })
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

    /**
     * THE PRE-WRITE SEAM IS MIRRORED, NAME FOR NAME (docs/API-NAMES.md §6.3).
     *
     * `PreWriteCheck`, the `beforeWriting` parameter, `ProfileStepKind
     * .writesToCard` and `ProfileError.NoWriteStepToGuard` are one API on two
     * platforms. **WHICH STEP KINDS WRITE IS THE LOAD-BEARING PART**: it decides
     * where a caller's check fires and therefore what "before the write" means,
     * so a platform that quietly added a second writing kind would move the
     * barrier on one side only.
     */
    @Test
    fun theWritingStepKindIsTheSameOneOnBothPlatforms() {
        assertEquals(
            "exactly one step kind writes, and both platforms must agree which",
            listOf(ProfileStepKind.changeReferenceData),
            ProfileStepKind.entries.filter { it.writesToCard },
        )
        // `verify` presents a password rather than storing one, and it is the
        // step that authorises the reads a check inspects. `native` is code the
        // host registered and the library cannot see inside it. Both are stated
        // limits, and both are asserted so neither can drift into a write.
        assertEquals(false, ProfileStepKind.verify.writesToCard)
        assertEquals(false, ProfileStepKind.native.writesToCard)
        assertEquals(false, ProfileStepKind.pso.writesToCard)
    }

    @Test
    fun thePreWriteSeamCarriesTheMirroredNames() {
        assertEquals("PreWriteCheck", PreWriteCheck::class.simpleName)
        assertEquals("NoWriteStepToGuard", ProfileError.NoWriteStepToGuard("changePin")::class.simpleName)
        assertEquals("changePin", ProfileError.NoWriteStepToGuard("changePin").operation)
    }

    /**
     * The shipped template names itself, and the string is public API on both
     * platforms because a host is instructed to compare against it.
     */
    /**
     * `ValueProvenance` IS SEVEN ORIGINS AND THEY ARE THE TWIN'S SEVEN.
     *
     * The vocabulary being CLOSED is half of why a profile cannot forge a stamp:
     * a case nobody can name is a case nobody can claim. So the membership is
     * pinned, not merely the spelling — an eighth origin added on one platform
     * only would mean the two libraries disagree about what a value can be, and
     * the boundary check reads exactly this set.
     *
     * The twin spells them `callerSupplied`, `cardFileContents`,
     * `profileMetadata`, `librarysDigest`, `cardResponse`, `hostOperation` and
     * `unattributed` — enum cases there, sealed subclasses here, which is the
     * same difference `TransportError` and `ProfileError` already carry.
     */
    @Test
    fun valueProvenanceIsTheTwinsSevenOrigins() {
        val cases = ValueProvenance::class.sealedSubclasses.mapNotNull { it.simpleName }.sorted()
        assertEquals(
            listOf(
                "CallerSupplied",
                "CardFileContents",
                "CardResponse",
                "HostOperation",
                "LibrarysDigest",
                "ProfileMetadata",
                "Unattributed",
            ),
            cases,
        )
    }

    /**
     * AND ITS SUMMARIES ARE BYTE-IDENTICAL TO THE TWIN'S, because they are what a
     * host reads in `ProfileError.UnprovenReturnValue`. A diagnosis that differs
     * between platforms is a diagnosis somebody debugs twice.
     */
    @Test
    fun theProvenanceSummariesReadTheSameOnBothPlatforms() {
        assertEquals(
            "the card's answer to a 'pso' carrying (this library's sha256 digest of " +
                "(supplied by the caller as 'challenge'))",
            ValueProvenance.CardResponse(
                ValueProvenance.LibrarysDigest(
                    ValueProvenance.CallerSupplied(ContextKey.challenge),
                    SigningDigest.sha256,
                ),
                ProfileStepKind.pso,
            ).summary,
        )
        assertEquals("read out of a card file", ValueProvenance.CardFileContents.summary)
        assertEquals("of unrecorded origin", ValueProvenance.Unattributed.summary)
        assertEquals(
            "read out of the profile as 'keys.signing.ref'",
            ValueProvenance.ProfileMetadata("keys.signing.ref").summary,
        )
        assertEquals("produced by the host's native operation 'x'", ValueProvenance.HostOperation("x").summary)
    }

    @Test
    fun theTemplateIdentifierIsTheSameStringOnBothPlatforms() {
        assertEquals("template", CardProfileLoader.templateCardIdentifier)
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
