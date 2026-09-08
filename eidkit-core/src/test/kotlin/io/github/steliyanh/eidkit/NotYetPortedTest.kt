/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.certificates.CardCertificate
import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.profile.CardProfileLoader
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportCapabilities
import io.github.steliyanh.eidkit.transport.CardTransportChain
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import io.github.steliyanh.eidkit.transport.wrappers.RecordingWrapper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE SCAFFOLD IS HONEST ABOUT BEING A SCAFFOLD, AND IT HAS RUN OUT OF SCAFFOLD.
 *
 * Everything not yet ported raised `NotImplementedError`, and every assertion
 * that named one has now been deleted by the wave that implemented it — which is
 * what this file is for. **Nothing reachable from a JVM test raises it any
 * more.** What remains unported is `NFCCardTransport.transceive` and
 * `CCIDCardTransport`, and those live in `eidkit-android` precisely because no
 * JVM test can reach them; asserting on them from here is not possible and
 * pretending otherwise would be the "guard that is trusted and does not work"
 * this repository is written against.
 *
 * What is kept is the set of assertions that OUTLIVE the port: properties that
 * were true while the thing was a stub and must stay true now that it is not. A
 * new stub added by a later wave belongs here, with its own line.
 */
class NotYetPortedTest {

    private object NoTransport : CardTransport {
        override val capabilities = CardTransportCapabilities(261, 258, false)
        override suspend fun transceive(command: CommandAPDU): ResponseAPDU = error("unreachable")
    }

    private fun session() = CardSession(
        CardProfileLoader.template(),
        CardTransportChain(NoTransport, recording = false, logging = false),
    )

    private fun assertNotImplemented(name: String, body: () -> Unit) {
        try {
            body()
            throw AssertionError("$name is implemented; remove it from NotYetPortedTest and test it properly")
        } catch (expected: NotImplementedError) {
            assertTrue(expected.message.orEmpty().isNotEmpty())
        }
    }

    /**
     * SECURE MESSAGING IS PORTED, AND THIS IS THE LINE THAT USED TO SAY
     * OTHERWISE.
     *
     * `SecureMessagingWrapper.transceive` now protects and unprotects, and it is
     * checked against the published ICAO Appendix D transcript in
     * `SpecSecureMessagingVectorTest`. What remains asserted here is the
     * property that outlives the port: the stage is INERT until PACE installs
     * keys, so a command sent before then reaches the link untouched rather than
     * failing or being silently dropped.
     */
    @Test
    fun secureMessagingIsPortedAndInertUntilInstalled() {
        val chain = CardTransportChain(NoTransport, recording = false, logging = false)
        assertTrue("the stage starts inert", !chain.secureMessaging.isEstablished)
        // Reaching the base transport is what "inert" means; NoTransport is the
        // proof it got there, because it is the only thing that can raise this.
        try {
            runBlocking { chain.transport.transceive(CommandAPDU(0, 0, 0, 0)) }
            throw AssertionError("the command did not reach the base transport")
        } catch (expected: IllegalStateException) {
            assertTrue(expected.message.orEmpty().isNotEmpty())
        }
    }

    /**
     * THE CERTIFICATE READER IS PORTED, AND THIS IS THE LINE THAT USED TO SAY
     * OTHERWISE.
     *
     * `CardCertificateTest` holds the three format decisions, the trailing-bytes
     * check and the negative matrix. What is asserted here is the property that
     * survives the port and that a caller depends on: empty input is a TYPED
     * error and not a crash, because the bytes come off a card nobody controls.
     */
    @Test
    fun theCertificateReaderRefusesEmptyInputWithATypedError() {
        for (body in listOf<() -> Unit>(
            { CardCertificate.fromDER(ByteArray(0)) },
            { CardCertificate.fromPEM("") },
        )) {
            try {
                body()
                throw AssertionError("empty input must be refused")
            } catch (expected: CardError.MalformedCertificate) {
                assertTrue(expected.message.orEmpty().isNotEmpty())
            }
        }
    }

    /**
     * The chain ASSEMBLES, even though no stage exchanges anything yet. The
     * assembly is the structural property — the secure messaging stage is
     * present from the beginning and inert until PACE installs keys into it,
     * which is what makes "protect every command after PACE" impossible to
     * forget.
     */
    @Test
    fun theTransportChainAssemblesInTheDocumentedOrder() {
        val plain = CardTransportChain(NoTransport, recording = false, logging = false)
        assertNotNull(plain.secureMessaging)
        assertSame(
            "with no logging and no recording, secure messaging is outermost",
            plain.secureMessaging,
            plain.transport,
        )
        assertTrue("no recorder unless recording was asked for", plain.recorder == null)

        val recording = CardTransportChain(NoTransport, recording = true, logging = true)
        assertTrue(recording.transport is RecordingWrapper)
        assertTrue(recording.recorder != null)
        assertNotNull(recording.secureMessaging)
        assertTrue("the secure messaging stage starts inert", !recording.secureMessaging.isEstablished)
    }
}
