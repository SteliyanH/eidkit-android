/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.operations.NativeOperationName
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.profile.ProfileValue
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.transport.CardTransportChain
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The declarative layer, exercised over a scripted transport: the profile drives
 * the interpreter, the interpreter drives the session.
 *
 * WHAT IS NOT HERE, AND WHY. The card-touching step kinds — select, readBinary,
 * mse, pso — reach `CardSession` methods that are Wave 3 stubs, so an end-to-end
 * ceremony cannot run yet. What IS tested is everything the interpreter decides
 * BEFORE it reaches the card: preconditions, dispatch, registration, variable
 * resolution and the order it does them in. Those are the parts that were
 * scattered across three ViewModels and one `startReading` in the predecessors.
 */
class InterpreterTest {

    private fun session(json: String = Fixtures.EXAMPLE_CARD): Pair<CardSession, ScriptedCardTransport> {
        val transport = ScriptedCardTransport(emptyList())
        val session = CardSession(
            Fixtures.profile(json),
            CardTransportChain(transport, recording = false, logging = false),
        )
        return session to transport
    }

    // ── Preconditions ────────────────────────────────────────────────────

    /**
     * AN OPERATION REFUSES TO RUN WITHOUT ITS CREDENTIAL, AND REACHES THE CARD
     * ZERO TIMES. Not once, and not "until the step that needs it": a half-run
     * ceremony leaves the card in a state neither side agreed on.
     */
    @Test
    fun anOperationWithoutItsCredentialTouchesTheCardNotAtAll() = runBlocking {
        val (session, transport) = session()
        val interpreter = StepInterpreter(session)
        val context = OperationContext(CardKeyType.rsa)

        val failure = assertProfileError {
            // signChallenge requires pace:userPin, which has not been established.
            interpreter.run("signChallenge", context)
        }
        assertTrue(failure is ProfileError.RequiredCapabilityMissing)
        assertTrue("the requirement is named", failure.message!!.contains("pace:userPin"))
        assertEquals("nothing may reach the card before its precondition holds", 0, transport.sent.size)
    }

    @Test
    fun anOperationWithItsCredentialGetsPastThePrecondition() = runBlocking {
        val (session, _) = session(Fixtures.REQUIRING_NATIVE)
        session.markCredentialEstablished("userPin")
        val interpreter = StepInterpreter(session)
        var ran = false
        interpreter.register(NativeOperationName.parseCardAccess) { _, _, _ -> ran = true }

        interpreter.run("guarded", OperationContext(CardKeyType.rsa))
        assertTrue("the precondition held, so the step ran", ran)
        assertEquals(listOf("userPin"), session.establishedCredentials)
    }

    @Test
    fun anUndefinedOperationIsReportedByName() = runBlocking {
        val (session, _) = session(Fixtures.EMPTY_TEMPLATE)
        val failure = assertProfileError {
            StepInterpreter(session).run("signChallenge", OperationContext(CardKeyType.rsa))
        }
        assertEquals("signChallenge", (failure as ProfileError.UndefinedOperation).name)
    }

    // ── Native dispatch ──────────────────────────────────────────────────

    @Test
    fun anUnregisteredNativeOperationIsReportedByName() = runBlocking {
        val (session, transport) = session(Fixtures.NATIVE_ONLY)
        // Nothing registered at all.
        val failure = assertProfileError {
            StepInterpreter(session).run("establishSession", OperationContext(CardKeyType.rsa))
        }
        assertEquals(
            NativeOperationName.parseCardAccess,
            (failure as ProfileError.UnregisteredNativeOperation).name,
        )
        assertEquals(0, transport.sent.size)
    }

    @Test
    fun aNativeOperationReceivesItsStepAndCanWriteIntoTheContext() = runBlocking {
        val (session, _) = session(Fixtures.NATIVE_ONLY)
        val interpreter = StepInterpreter(session)
        val context = OperationContext(CardKeyType.rsa)

        interpreter.register(NativeOperationName.parseCardAccess) { given, step, values ->
            assertEquals("the operation is handed the session it runs against", session, given)
            assertEquals(NativeOperationName.parseCardAccess, step.native)
            values["parsed"] = RuntimeValue.Bytes(bytes(1, 2))
        }
        interpreter.run("establishSession", context)
        assertArrayEquals(bytes(1, 2), context["parsed"]?.bytesValue)
    }

    @Test
    fun registeringTwiceUnderOneNameReplaces() = runBlocking {
        val (session, _) = session(Fixtures.NATIVE_ONLY)
        val interpreter = StepInterpreter(session)
        val calls = mutableListOf<String>()

        interpreter.register(NativeOperationName.parseCardAccess) { _, _, _ -> calls.add("first") }
        interpreter.register(NativeOperationName.parseCardAccess) { _, _, _ -> calls.add("second") }
        interpreter.run("establishSession", OperationContext(CardKeyType.rsa))

        assertEquals(listOf("second"), calls)
        assertEquals(listOf(NativeOperationName.parseCardAccess), interpreter.registeredNativeOperations)
    }

    @Test
    fun stepsRunInTheOrderTheProfileWroteThem() = runBlocking {
        val (session, _) = session(Fixtures.THREE_NATIVES)
        val interpreter = StepInterpreter(session)
        val order = mutableListOf<String>()
        for (name in NativeOperationName.all) {
            interpreter.register(name) { _, _, _ -> order.add(name) }
        }
        interpreter.run("establishSession", OperationContext(CardKeyType.rsa))
        assertEquals(NativeOperationName.all, order)
    }

    /**
     * A NATIVE OPERATION'S OWN FAILURE PROPAGATES UNCHANGED. The interpreter
     * never converts one error domain into another and never swallows — the
     * host named this failure and the host must get it back.
     */
    @Test
    fun aFailingNativeOperationPropagatesItsOwnError() = runBlocking {
        val (session, _) = session(Fixtures.NATIVE_ONLY)
        val interpreter = StepInterpreter(session)
        interpreter.register(NativeOperationName.parseCardAccess) { _, _, _ ->
            throw IllegalStateException("the host's own error")
        }
        try {
            interpreter.run("establishSession", OperationContext(CardKeyType.rsa))
            fail("the host's exception must propagate")
        } catch (expected: IllegalStateException) {
            assertEquals("the host's own error", expected.message)
        }
    }

    // ── Variable resolution ──────────────────────────────────────────────

    /**
     * THE SIGNING KEY REFERENCE FOLLOWS THE CALLER'S KEY TYPE, AND THAT IS THE
     * FIX FOR A SHIPPED DEFECT. The predecessor put the card's reference byte in
     * an enum's raw value and then hard-coded RSA at both call sites, so a card
     * with EC keys failed with no diagnosis. The reference now comes from the
     * profile and the SLOT from the context.
     */
    @Test
    fun theKeyReferenceResolvedDependsOnTheContextsKeyType() {
        val (session, _) = session()
        val interpreter = StepInterpreter(session)
        val reference = ProfileValue.Reference("keys.signing.ref")

        for (keyType in CardKeyType.entries) {
            val expected = session.profile.key("signing").slot(keyType)!!.reference
            val resolved = interpreter.resolveBytes(reference, OperationContext(keyType))
            assertArrayEquals("key type $keyType", byteArrayOf(expected), resolved)
        }

        val rsa = interpreter.resolveBytes(reference, OperationContext(CardKeyType.rsa))
        val ec = interpreter.resolveBytes(reference, OperationContext(CardKeyType.ec))
        assertTrue("the two slots must not resolve to the same reference", !rsa.contentEquals(ec))
    }

    @Test
    fun theSignatureLengthResolvesPerKeyType() {
        val (session, _) = session()
        val interpreter = StepInterpreter(session)
        val reference = ProfileValue.Reference("keys.signing.signatureLength")
        assertEquals(512, interpreter.resolveInt(reference, OperationContext(CardKeyType.rsa)))
        assertEquals(256, interpreter.resolveInt(reference, OperationContext(CardKeyType.ec)))
    }

    @Test
    fun credentialReferencesResolveOutOfTheProfile() {
        val (session, _) = session()
        val interpreter = StepInterpreter(session)
        val context = OperationContext(CardKeyType.rsa)
        val expected = session.profile.credential("userPin").keyReference

        assertArrayEquals(
            byteArrayOf(expected),
            interpreter.resolveBytes(ProfileValue.Reference("credentials.userPin.keyRef"), context),
        )
        assertEquals(6, interpreter.resolveInt(ProfileValue.Reference("credentials.userPin.length"), context))
    }

    @Test
    fun aReferenceThatIsNotAProfilePathResolvesAgainstTheContext() {
        val (session, _) = session()
        val interpreter = StepInterpreter(session)
        val context = OperationContext(CardKeyType.rsa)
        // The value is deliberately NOT a plausible PIN. What is under test is
        // that text reaches the card as its UTF-8 bytes; a run of digits here
        // would be a byte-shaped literal in a repository that forbids them, for
        // no gain to the assertion.
        val supplied = "replacement-value"
        context["newPin"] = RuntimeValue.Text(supplied)

        // TEXT RESOLVES TO ITS UTF-8 BYTES, which is how a PIN, a CAN or a PUK
        // supplied by the host reaches the card. The predecessor wrote a FIXED
        // replacement PIN at this point, so every unblocked card in the field
        // ended up sharing one.
        assertArrayEquals(
            supplied.toByteArray(Charsets.UTF_8),
            interpreter.resolveBytes(ProfileValue.Reference("newPin"), context),
        )
    }

    @Test
    fun anUnresolvedVariableIsReportedByName() {
        val (session, _) = session()
        val interpreter = StepInterpreter(session)
        val failure = assertProfileError {
            // newPin was never supplied.
            interpreter.resolveBytes(ProfileValue.Reference("newPin"), OperationContext(CardKeyType.rsa))
        }
        assertEquals("newPin", (failure as ProfileError.UnresolvedVariable).name)
    }

    @Test
    fun anUnknownMemberOfAProfileNamespaceIsReported() {
        val (session, _) = session()
        val interpreter = StepInterpreter(session)
        val failure = assertProfileError {
            interpreter.resolveBytes(
                ProfileValue.Reference("keys.signing.colour"),
                OperationContext(CardKeyType.rsa),
            )
        }
        assertEquals("keys.signing.colour", (failure as ProfileError.UnresolvedVariable).name)
    }

    @Test
    fun aKeyTypeTheProfileDoesNotDeclareIsADanglingReference() {
        val (session, _) = session(Fixtures.RSA_ONLY)
        val interpreter = StepInterpreter(session)
        val failure = assertProfileError {
            interpreter.resolveBytes(
                ProfileValue.Reference("keys.signing.ref"),
                OperationContext(CardKeyType.ec),
            )
        }
        assertEquals(CardKeyType.ec.wireValue, (failure as ProfileError.DanglingReference).name)
    }

    @Test
    fun literalsAndIntegersResolveWithoutLookingAnythingUp() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val (session, _) = session()
        val interpreter = StepInterpreter(session)
        val context = OperationContext(CardKeyType.rsa)

        assertArrayEquals(bytes(1, 2, 3), interpreter.resolveBytes(ProfileValue.Literal(bytes(1, 2, 3)), context))
        assertEquals(7, interpreter.resolveInt(ProfileValue.Integer(7), context))
        // A literal read as an integer is big-endian, which is how every length
        // in this protocol family is written. The expectation is COMPUTED rather
        // than written out, so the test says "high byte first" rather than
        // restating one number in two spellings.
        val high = 1
        val low = 2
        assertEquals(
            (high shl Byte.SIZE_BITS) or low,
            interpreter.resolveInt(ProfileValue.Literal(bytes(high, low)), context),
        )
    }

    private inline fun assertProfileError(body: () -> Unit): ProfileError {
        try {
            body()
        } catch (expected: ProfileError) {
            return expected
        }
        fail("expected a ProfileError")
        error("unreachable")
    }
}
