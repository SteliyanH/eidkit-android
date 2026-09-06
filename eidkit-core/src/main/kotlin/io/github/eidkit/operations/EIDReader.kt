/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.operations

import io.github.eidkit.profile.CardKeyType
import io.github.eidkit.profile.CardProfile
import io.github.eidkit.profile.OperationContext
import io.github.eidkit.session.CardConnection
import java.util.Base64

/**
 * What `signChallenge` returns.
 *
 * IT CARRIES DER BYTES, NOT PARSED CERTIFICATES, and deliberately: the
 * operations layer returns what the card gave it. A host that wants fields hands
 * those bytes to `CardCertificate`.
 *
 * THREAD SAFETY: safe to publish; arrays are copied in and out.
 */
public class SignedChallenge(signature: ByteArray, certificate: ByteArray, certificateChain: List<ByteArray>) {
    private val signatureStorage = signature.copyOf()
    private val certificateStorage = certificate.copyOf()
    private val chainStorage = certificateChain.map { it.copyOf() }

    public val signature: ByteArray get() = signatureStorage.copyOf()
    public val certificate: ByteArray get() = certificateStorage.copyOf()
    public val certificateChain: List<ByteArray> get() = chainStorage.map { it.copyOf() }

    public val signatureBase64: String get() = Base64.getEncoder().encodeToString(signatureStorage)
    public val certificateBase64: String get() = Base64.getEncoder().encodeToString(certificateStorage)
    public val certificateChainBase64: List<String>
        get() = chainStorage.map { Base64.getEncoder().encodeToString(it) }
}

/** What `readCertificateChain` returns. DER bytes, for the reason above. */
public class CertificateChain(certificate: ByteArray, chain: List<ByteArray>) {
    private val certificateStorage = certificate.copyOf()
    private val chainStorage = chain.map { it.copyOf() }

    public val certificate: ByteArray get() = certificateStorage.copyOf()
    public val chain: List<ByteArray> get() = chainStorage.map { it.copyOf() }

    public val certificateBase64: String get() = Base64.getEncoder().encodeToString(certificateStorage)
    public val chainBase64: List<String> get() = chainStorage.map { Base64.getEncoder().encodeToString(it) }
}

/**
 * Layer 4. The public API.
 *
 * Each operation is a NAMED STEP-LIST IN THE PROFILE, executed by the
 * interpreter. The methods below are conveniences over [run] that name the
 * standard operations and give their inputs names.
 *
 * ```kotlin
 * val transport = NFCCardTransport(isoDep)          // the host's own IsoDep
 * val reader = EIDReader(profile, DirectCardConnection(transport))
 * ```
 *
 * Only the transport's construction differs from iOS.
 *
 * ## IT CAN THROW THREE TYPES, AND THAT IS DELIBERATE
 *
 * `CardError`, `TransportError` AND `ProfileError`. **A host catching only
 * `CardError` will miss the other two.** That is a known and accepted limitation
 * of this revision, not an oversight (docs/API-NAMES.md §3.1): making it one
 * type means rewrapping a `TransportError` as `CardError.Transport(...)`, which
 * changes the value callers already catch.
 *
 * **This platform must make the SAME decision and document it the same way.** If
 * one platform quietly normalises to a single error type and the other does not,
 * a host written against one will silently mishandle failures on the other —
 * which is precisely the class of divergence this library exists to delete. If
 * this is ever changed, it changes on both platforms, in the same review, with a
 * major version.
 *
 * ## THREAD SAFETY (docs/API-NAMES.md §1.1)
 *
 * Safe to publish, with nothing asserted. This is the object a host stores in a
 * ViewModel and calls from a coroutine. Every property is a `val` of a type that
 * is itself publishable.
 *
 * @param recordTranscripts capture logical exchanges. A transcript from a real
 *   card must never be committed to this repository.
 */
public class EIDReader(
    public val profile: CardProfile,
    private val connection: CardConnection,
    private val recordTranscripts: Boolean = false,
) {
    /**
     * @param keyType HAS NO DEFAULT. The iOS predecessor hard-coded `.rsa` at
     *   both call sites, so a card shipping EC keys would have broken silently
     *   (`EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 9).
     */
    public suspend fun signChallenge(
        challenge: String,
        pin: String,
        can: String?,
        keyType: CardKeyType,
    ): SignedChallenge = TODO("Wave 4 — the operations layer lands on top of the interpreter")

    public suspend fun changePin(oldPin: String, newPin: String, can: String? = null): Unit =
        TODO("Wave 4 — the operations layer lands on top of the interpreter")

    /**
     * @param newPin HAS NO DEFAULT. The iOS predecessor wrote a fixed literal
     *   into the card here (`EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 8), and
     *   the Android predecessor had no unblock at all.
     */
    public suspend fun unblockCard(puk: String, newPin: String, can: String): Unit =
        TODO("Wave 4 — the operations layer lands on top of the interpreter")

    public suspend fun readCertificateChain(pin: String, can: String? = null): CertificateChain =
        TODO("Wave 4 — the operations layer lands on top of the interpreter")

    /**
     * Runs any operation the profile defines, including ones this library has
     * never heard of. The convenience methods above are this with a name.
     */
    public suspend fun run(operationNamed: String, context: OperationContext): Unit =
        TODO("Wave 4 — the operations layer lands on top of the interpreter")
}
