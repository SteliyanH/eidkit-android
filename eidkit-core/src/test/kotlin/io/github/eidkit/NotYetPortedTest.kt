/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit

import io.github.eidkit.certificates.CardCertificate
import io.github.eidkit.profile.CardProfileLoader
import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportCapabilities
import io.github.eidkit.transport.CardTransportChain
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU
import io.github.eidkit.transport.wrappers.RecordingWrapper
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * THE SCAFFOLD IS HONEST ABOUT BEING A SCAFFOLD.
 *
 * Everything not yet ported raises `NotImplementedError`. That is the correct
 * content for it: a stub that returns a plausible-looking empty value would be a
 * component that silently does nothing, which is the failure mode this whole
 * project is written against. These assertions make "not implemented" a property
 * the build checks, so a later wave cannot quietly leave one behind.
 *
 * Delete a line here when the thing it names is implemented and has its own
 * tests. The count is the port's progress bar.
 */
class NotYetPortedTest {

    private object NoTransport : CardTransport {
        override val capabilities = CardTransportCapabilities(261, 258, false)
        override suspend fun transceive(command: CommandAPDU): ResponseAPDU = error("unreachable")
    }

    private fun assertNotImplemented(name: String, body: () -> Unit) {
        try {
            body()
            throw AssertionError("$name is implemented; remove it from NotYetPortedTest and test it properly")
        } catch (expected: NotImplementedError) {
            assertTrue(expected.message.orEmpty().isNotEmpty())
        }
    }

    @Test
    fun theApduCodecIsNotYetPorted() {
        assertNotImplemented("CommandAPDU.serialize") {
            CommandAPDU(0, 0, 0, 0).serialize()
        }
        assertNotImplemented("CommandAPDU.fromRawEncoding") {
            CommandAPDU.fromRawEncoding(byteArrayOf(0, 0, 0, 0))
        }
        assertNotImplemented("ResponseAPDU.fromRawEncoding") {
            ResponseAPDU.fromRawEncoding(byteArrayOf(0, 0))
        }
    }

    @Test
    fun theProfileLoaderIsNotYetPorted() {
        assertNotImplemented("CardProfileLoader.load") { CardProfileLoader.load(ByteArray(0)) }
    }

    @Test
    fun theCertificateReaderIsNotYetPorted() {
        assertNotImplemented("CardCertificate.fromDER") { CardCertificate.fromDER(ByteArray(0)) }
        assertNotImplemented("CardCertificate.fromPEM") { CardCertificate.fromPEM("") }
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
