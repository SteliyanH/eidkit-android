/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit

import io.github.eidkit.certificates.CardCertificate
import io.github.eidkit.core.CardError
import io.github.eidkit.operations.EIDReader
import io.github.eidkit.operations.StandardNativeOperations
import io.github.eidkit.profile.CardKeyType
import io.github.eidkit.profile.CardProfileLoader
import io.github.eidkit.profile.OperationContext
import io.github.eidkit.profile.StepInterpreter
import io.github.eidkit.session.CardSession
import io.github.eidkit.session.DirectCardConnection
import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportCapabilities
import io.github.eidkit.transport.CardTransportChain
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU
import io.github.eidkit.transport.wrappers.RecordingWrapper
import kotlinx.coroutines.runBlocking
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
     * THE CARD SESSION'S COMMANDS ARE PORTED, AND THIS IS THE LINE THAT USED TO
     * SAY OTHERWISE. `CardSessionTest` holds the chunked read, the status-word
     * precedence and the credential gate.
     *
     * WHAT IS STILL ABSENT IS THE LAYER ABOVE THEM: the native operations that
     * join the interpreter to the protocol engines, and the public entry point
     * over both. Those raise `NotImplementedError`, and this is the progress bar
     * that says so.
     */
    @Test
    fun theOperationsLayerIsNotYetPorted() {
        assertNotImplemented("StandardNativeOperations.register") {
            StandardNativeOperations.register(StepInterpreter(session()))
        }
        assertNotImplemented("EIDReader.run") {
            runBlocking {
                EIDReader(CardProfileLoader.template(), DirectCardConnection(NoTransport))
                    .run("establishSession", OperationContext(CardKeyType.rsa))
            }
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
