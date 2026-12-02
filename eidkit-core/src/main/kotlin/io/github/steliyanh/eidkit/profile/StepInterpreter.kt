/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

import io.github.steliyanh.eidkit.certificates.CardCertificate
import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.core.error
import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.protocols.SigningDigest
import io.github.steliyanh.eidkit.session.CardSession

/**
 * A value produced or consumed while an operation runs.
 */
public sealed class RuntimeValue {
    public class Bytes(bytes: ByteArray) : RuntimeValue() {
        private val storage: ByteArray = bytes.copyOf()
        public val value: ByteArray get() = storage.copyOf()
    }

    public class ByteGroups(groups: List<ByteArray>) : RuntimeValue() {
        private val storage: List<ByteArray> = groups.map { it.copyOf() }
        public val value: List<ByteArray> get() = storage.map { it.copyOf() }
    }

    public data class Text(public val value: String) : RuntimeValue()

    public data class Integer(public val value: Int) : RuntimeValue()

    /**
     * The bytes this value stands for.
     *
     * TEXT COUNTS, AND IT HAS TO. A PIN, a CAN and a PUK arrive from the host as
     * text and reach the card as their UTF-8 bytes; a `bytesValue` that answered
     * null for text would make every `verify` and every `changeReferenceData`
     * step fail with "unresolved variable" for a variable that was supplied.
     * The twin does the same conversion at the same place.
     */
    public val bytesValue: ByteArray?
        get() = when (this) {
            is Bytes -> value
            is Text -> value.toByteArray(Charsets.UTF_8)
            else -> null
        }
    public val groupsValue: List<ByteArray>? get() = (this as? ByteGroups)?.value
    public val textValue: String? get() = (this as? Text)?.value
    public val integerValue: Int? get() = (this as? Integer)?.value
}

/**
 * The values an operation reads from and writes into.
 *
 * [keyType] HAS NO DEFAULT, on purpose. The iOS predecessor hard-coded `.rsa` at
 * both call sites, so a card
 * shipping EC keys would have broken silently.
 *
 * ## THREAD SAFETY: SAFE TO HAND OFF, NEVER SAFE TO SHARE
 *
 * This said "NOT publishable", which was stricter than the truth and no use to
 * a host. It described how the LIBRARY uses the type — constructed inside a
 * `withTransport` body, mutated by one interpreter on one coroutine, discarded
 * when the body returns — and a host reading it would have concluded it needed
 * a lock it does not need, or given up on the shape the library itself
 * documents. [io.github.steliyanh.eidkit.operations.EIDReader.run] is PUBLIC
 * and takes a context the HOST built, so the crossing is real: seeded on the
 * main thread off a text field, used by an operation on `Dispatchers.IO`.
 *
 * **HANDING IT OFF IS SAFE.** Constructing it on one thread and using it on
 * another is safe provided the hand-off carries a happens-before edge, and
 * every ordinary one does: starting a coroutine, `withContext`, `await`,
 * submitting to an executor, `Thread.start()` and `join()`. The JMM makes every
 * write before the edge visible after it, so the values and their stamps arrive
 * whole.
 *
 * **SHARING IT IS NOT SAFE, AND NO EDGE FIXES THAT.** [storage], [origins] and
 * [answers] are plain mutable collections and [currentStepAttribution] is a
 * bare `var`, none of them guarded. Two threads touching one instance at the
 * same time is a data race. The library never does it and neither should a
 * host.
 *
 * **THE OBLIGATION THIS PLATFORM COULD NOT ENFORCE IS GONE, AND IT WAS DELETED
 * BY CONSTRUCTION RATHER THAN BY PROSE.** This paragraph used to read: the host
 * keeps a reference to the very object the interpreter writes into, so reading
 * it from another thread while `run` is suspended is a genuine data race — read
 * it after `run` returns, and no annotation on this platform will say so. **That
 * was true, and a request is not a mechanism.**
 * [io.github.steliyanh.eidkit.operations.EIDReader.run] now takes a
 * [snapshot] of the context it is given, runs the whole operation against the
 * COPY, and RETURNS it. The host's object is not a party to the operation and is
 * never written, so the race it described cannot occur — there is no shared
 * object left to race over. The divergence note on that method says why this
 * platform returns where the twin takes `inout`, and why the mismatch must not
 * be "fixed".
 *
 * WHAT IS LEFT IS THE PLAIN OBJECT RULE, WHICH IS STILL WORTH KNOWING. Two
 * threads touching ONE instance at the same time is still a data race — this
 * type is not thread-safe and does not claim to be — but the library no longer
 * hands anybody a second reference to one, so a host has to construct that
 * situation on purpose to reach it.
 *
 * THE TWIN'S SHAPE IS DIFFERENT AND MUST NOT BE COPIED ACROSS. There
 * `OperationContext` is a `Sendable` VALUE, checked by the compiler, so a
 * crossing is a COPY and `inout` gives the call exclusive access for its
 * duration. Here it is a mutable class, so the copy is taken by hand and handed
 * back. **The GUARANTEE is identical on both platforms; only the idiom that
 * delivers it differs.** `docs/API-NAMES.md` §1.1 states both, side by side,
 * deliberately not in one sentence. `ThreadSafetyContractTest` holds the object
 * rule and `CeremonyTest` holds the isolation of the caller's own context.
 */
public class OperationContext(
    public val keyType: CardKeyType,
    values: Map<String, RuntimeValue> = emptyMap(),
    /**
     * What the `hashChallenge` native operation hashes with.
     *
     * A TYPED PROPERTY BESIDE [keyType], NOT AN ENTRY IN [values], AND FOR THE
     * SAME REASON. Both are choices the CALLER makes about how the operation
     * runs, rather than data flowing through it, and neither is something a
     * profile may name. Putting the signing digest into [values] would make it a
     * string a profile could write, which is exactly the property [SigningDigest]
     * exists to remove.
     *
     * It defaults, so a caller that expresses no preference gets SHA-256 rather
     * than whatever the card's PACE cipher happened to imply.
     */
    public val signingDigest: SigningDigest = SigningDigest.default,
) {
    private val storage: MutableMap<String, RuntimeValue> = values.toMutableMap()

    /**
     * WHERE EACH VALUE CAME FROM, KEYED BY THE SAME NAME AND HELD BESIDE IT
     * RATHER THAN INSIDE IT.
     *
     * Beside, and not inside [RuntimeValue], BECAUSE A PROFILE CAN CHOOSE A
     * VALUE. A step decides which octets land under a name; nothing a profile
     * writes decides what is recorded here, because every entry is written by the
     * interpreter branch that actually produced the value. [ValueProvenance] sets
     * that argument out in full.
     *
     * Private, and read through [provenanceOf], so a key nothing wrote answers
     * [ValueProvenance.Unattributed] rather than null — "nothing said" must be a
     * value a check can refuse, not an absence that reads as agreement.
     *
     * Seeded values are the CALLER'S, by name. That is what makes
     * `CallerSupplied(ContextKey.challenge)` mean the string a host passed to
     * `signChallenge` rather than merely a name a profile could also have written
     * to: a step that writes `into: "challenge"` replaces the stamp with whatever
     * that step actually did.
     */
    private val origins: MutableMap<String, ValueProvenance> =
        values.keys.associateWith { ValueProvenance.CallerSupplied(it) as ValueProvenance }.toMutableMap()

    /**
     * THE CARD ANSWERS THIS OPERATION KEPT, IN THE ORDER IT KEPT THEM.
     *
     * A ledger rather than a count, because the question at the boundary is not
     * "how many card answers were there" but "how many answers to THIS digest
     * were kept, so that which one the caller receives is not a guess". A `pso`
     * whose answer is discarded — no `into` — never appears here and cannot be
     * the value returned.
     *
     * It is not cleared between the preamble and the operation: one
     * [StepInterpreter] runs both against one context, and an answer kept by
     * `establishSession` is as much a kept answer as any other.
     */
    private val answers: MutableList<ValueProvenance> = mutableListOf()

    /**
     * What the interpreter is running RIGHT NOW, for stamping a write made
     * through the public [set].
     *
     * `internal`, so no Kotlin consumer can set it: a host's native operation
     * writes through [set] and is stamped [ValueProvenance.HostOperation], and
     * there is no spelling available to it that says anything else.
     *
     * `@JvmSynthetic` BECAUSE `internal` IS NOT A BOUNDARY ON THIS PLATFORM.
     * Kotlin compiles an `internal` member to a public JVM method with a mangled
     * name — `setCurrentStepAttribution$eidkit_android_eidkit_core` — which a
     * Java-source host in the same process could call directly. `@JvmSynthetic`
     * makes `javac` refuse the reference, which is what the twin's `internal`
     * gives for free. It stops Java SOURCE and nothing else; see
     * [ValueProvenance] for what remains and why it is not the guarantee it
     * looks like. `ProfileVisibilityTest` asserts this against the class file.
     */
    @get:JvmSynthetic
    @set:JvmSynthetic
    internal var currentStepAttribution: ValueProvenance? = null

    public val values: Map<String, RuntimeValue> get() = storage.toMap()

    /** The kept card answers, oldest first. */
    public val keptCardAnswers: List<ValueProvenance> get() = answers.toList()

    public operator fun get(key: String): RuntimeValue? = storage[key]

    /**
     * Reading is unchanged; WRITING THROUGH THIS IS STAMPED.
     *
     * It is the only write available outside this module, so it is where a host
     * native operation's output is attributed. Inside a `native` step it records
     * that host operation by name; outside any step it records the caller.
     * Neither can be chosen by the writer.
     */
    public operator fun set(key: String, value: RuntimeValue) {
        storage[key] = value
        origins[key] = currentStepAttribution ?: ValueProvenance.CallerSupplied(key)
    }

    /**
     * Where the value under [key] came from. [ValueProvenance.Unattributed] when
     * nothing wrote it, which is a fact a check can refuse rather than an absence.
     */
    public fun provenanceOf(key: String): ValueProvenance = origins[key] ?: ValueProvenance.Unattributed

    /**
     * Writes a value the INTERPRETER produced, with the origin the branch that
     * produced it knows. Internal: a profile and a host both reach [set] instead,
     * and neither can name an origin.
     *
     * `@JvmSynthetic` for the reason given on [currentStepAttribution]. THIS IS
     * THE ONE THAT MATTERED: a Java-source host calling
     * `record$eidkit_android_eidkit_core` places any [ValueProvenance] it likes
     * under any name, which is the exact stamp
     * `signatureThisLibraryCanVouchFor` requires and the ledger entry it counts.
     */
    @JvmSynthetic
    internal fun record(key: String, value: RuntimeValue, from: ValueProvenance) {
        storage[key] = value
        origins[key] = from
        if (from is ValueProvenance.CardResponse) answers.add(from)
    }

    /**
     * A COPY, PROVENANCE AND ALL. **TWO CALLERS NOW, AND THE SECOND ONE IS LOAD
     * BEARING.**
     *
     * `OperationContext` is a mutable class on this platform and a value on the
     * twin, so a fresh one is constructed to give both platforms the same
     * guarantee: a check observes, it does not steer. It must carry the stamps
     * too, or the two platforms would hand a host different objects.
     *
     *  1. **[PreWriteCheck]** receives one, for the reason above.
     *  2. **[io.github.steliyanh.eidkit.operations.EIDReader.run]** runs the
     *     WHOLE OPERATION against one and returns it, so the host's own object
     *     is never written and the data race the KDoc on this type used to ask
     *     hosts to avoid cannot occur.
     *
     * **WHAT IT MUST CARRY, AND WHY SILENTLY DROPPING EITHER WOULD BE INVISIBLE
     * TO THE SUITE.** [origins] verbatim and [answers] verbatim — not reseeded,
     * not reset. `signatureThisLibraryCanVouchFor` reads the first for the
     * `unprovenReturnValue` refusal and the second for the exactly-one-kept-
     * answer clause, and it now reads them off the value THIS function returned.
     * A copy that reseeded the stamps as [ValueProvenance.CallerSupplied] or
     * started the ledger empty would disarm both while every value in the map
     * still looked right. The three lines below are the whole of that promise.
     *
     * `@JvmSynthetic` for the reason given on [currentStepAttribution]. A host
     * receives a snapshot through [PreWriteCheck] or as `run`'s return value; it
     * does not take one.
     */
    @JvmSynthetic
    internal fun snapshot(): OperationContext {
        val copy = OperationContext(keyType, values, signingDigest)
        copy.origins.clear()
        copy.origins.putAll(origins)
        copy.answers.addAll(answers)
        return copy
    }
}

/**
 * A step of real logic, registered in code and named by the profile.
 *
 * DELIBERATELY UNTYPED FAILURE (docs/API-NAMES.md §3.1). A native operation is
 * supplied by the host, so its failures are the host's to name. It also reaches
 * the card through `CardSession`, which sits above `transceive`.
 */
public fun interface NativeOperation {
    public suspend fun run(session: CardSession, step: ProfileStep, context: OperationContext)
}

/**
 * A caller's own check, run inside the card session immediately before the first
 * step that writes to the card, and allowed to STOP it.
 *
 * ## WHY THIS EXISTS
 *
 * Both applications this library is extracted from read the certificate off the
 * card, compared an identifier in it against the signed-in user, and abandoned
 * the operation when the two did not match. `changePin` could not express that:
 * it ran a whole step list and handed back nothing until the step list was
 * finished, so a host had two options — drop the check, or rebuild the whole
 * operation out of `EIDReader.run`. Neither is acceptable for a check that is
 * the only thing standing between one person's PIN and another person's card.
 *
 * ## WHAT IT IS HANDED
 *
 * A SNAPSHOT of the operation context as it stands at that moment: every value
 * the steps before the write have read out of the card, under the names the
 * profile's `into` fields gave them. The certificate a profile reads into
 * `ContextKey.certificate` is `context[ContextKey.certificate]?.bytesValue`.
 *
 * It is a COPY. `OperationContext` is a mutable class on this platform and a
 * value on the twin, so a fresh one is constructed here to give both platforms
 * the same guarantee: a check observes, it does not steer.
 *
 * The context and not the certificate alone, and that is a deliberate choice.
 * The seam is one rule applied to every operation that writes — `changePin`,
 * `unblockCard`, and any operation a profile defines that this library has never
 * heard of — and only the context is common to all of them. A parameter typed as
 * certificate bytes would be right for one operation, would force the library to
 * invent an empty value for a profile that reads no certificate, and would
 * silently hide everything else the card returned. Nothing is lost: the
 * certificate is in there under a name the contract fixes.
 *
 * ## WHERE IT FIRES, AND WHY THAT IS NOT ONLY "BEFORE A WRITE"
 *
 * Before the first step whose [ProfileStepKind.mayMutateCard] is true — a known
 * write, OR a step whose effect on retained card state the PROFILE decides and
 * this library therefore cannot promise anything about ([ProfileStepKind] and
 * [CardMutation] say which is which and why). It used to be "the first step that
 * writes", where "writes" was a `Boolean` with no spelling for "I cannot know",
 * so a step the library could not decide was silently treated as inert.
 *
 * NOTHING MOVED FOR THE OPERATIONS THAT ALREADY HAD A BARRIER. `changePin` and
 * `unblockCard` reach `changeReferenceData` through steps that are all decidably
 * inert, so the check fires exactly where it always did. What changed is that an
 * operation whose only questionable step is one the profile parameterises now
 * gets a barrier at all, instead of being told there was nothing to guard.
 *
 * ## WHAT THROWING DOES
 *
 * The step is NEVER DISPATCHED. Not "the write fails" — the command
 * is never encoded and never reaches the transport, so a transport that would
 * have answered one records zero write exchanges. `PreWriteCheckTest` counts
 * them.
 *
 * ## DELIBERATELY UNTYPED FAILURE, AND FOR THE THIRD TIME THE SAME REASON
 *
 * The error belongs to the CALLER'S domain and comes back UNCHANGED. This
 * library neither wraps it, nor logs it as one of its own, nor converts it.
 * `CardConnection.withTransport`'s body and [NativeOperation] are already
 * documented this way for exactly this reason (docs/API-NAMES.md §3.1); this is
 * the third member of that set and it is not a new decision.
 */
public fun interface PreWriteCheck {
    public suspend fun check(context: OperationContext)
}

/**
 * Executes a profile's step lists.
 *
 * THIS IS WHERE TWO OF THE PREDECESSORS' DIVERGENCES ARE SETTLED. CAN-to-PIN
 * chaining lived in three different Android ViewModels and
 * inside `EIDReader.startReading` on iOS; challenge hashing lived in
 * `CardService.sign()` on one platform and `PACEHandler.getHashedChallenge()` on
 * the other. The ceremony is now declared once, in one profile, and both
 * platforms run it.
 *
 * THREAD SAFETY: NOT publishable, deliberately. One interpreter, one coroutine,
 * one `withTransport` body.
 */
public class StepInterpreter(private val session: CardSession) {

    private val natives = mutableMapOf<String, NativeOperation>()

    /** Registering twice under one name replaces. */
    public fun register(name: String, operation: NativeOperation) {
        natives[name] = operation
    }

    public val registeredNativeOperations: List<String> get() = natives.keys.sorted()

    /**
     * Runs a named operation from the profile, step by step, in order.
     *
     * PRECONDITIONS ARE CHECKED BEFORE THE FIRST STEP, NOT BEFORE THE ONE THAT
     * NEEDS THEM. An operation declaring `requires: ["pace:userPin"]` must reach
     * the card ZERO times when that credential has not been established — not
     * once, and not "until the step that needs it". A half-run ceremony leaves
     * the card in a state neither side agreed on.
     *
     * A FAILING STEP IS LOGGED WITH ITS INDEX AND RETHROWN UNCHANGED. The
     * interpreter never converts one error domain into another and never
     * swallows: a `TransportError` from a card leaving the field reaches the
     * caller as itself, which is the property the transport contract requires of
     * every layer above it.
     *
     * A [beforeWriting] CHECK IS RUN ONCE, IMMEDIATELY BEFORE THE FIRST STEP
     * whose kind [ProfileStepKind.mayMutateCard]. Throwing from it abandons the
     * operation with that error, unchanged, and that step is never dispatched.
     * Supplying one for an operation with no such step is refused before the
     * first step runs, with [ProfileError.NoWriteStepToGuard] — the acceptance
     * predicate and the firing predicate are THE SAME ONE, which is what makes
     * "accepted" mean "will fire":
     * `EIDReader` refuses it earlier still, before it even takes the connection,
     * and the two answer to different owners — this one covers an interpreter
     * driven directly. A check that never fires is the failure mode the whole
     * seam exists to prevent, so the cost of checking twice is one `none`.
     *
     * @throws ProfileError.UndefinedOperation, .RequiredCapabilityMissing,
     *   .UnregisteredNativeOperation, .MissingRequiredField, .UnresolvedVariable,
     *   .NoWriteStepToGuard
     * @throws io.github.steliyanh.eidkit.core.CardError from the card.
     * @throws io.github.steliyanh.eidkit.core.TransportError from the link, UNCHANGED.
     */
    public suspend fun run(operationNamed: String, context: OperationContext, beforeWriting: PreWriteCheck? = null) {
        val operation = session.profile.operation(operationNamed)
        // BEFORE the credential gate, deliberately. A check supplied for an
        // operation that writes nothing is a mistake in the CALLER'S code and is
        // true of the profile alone; "you have not established pace:x yet" is a
        // fact about session state and would be the wrong first thing to tell
        // somebody whose call could never have worked whatever the state was.
        if (beforeWriting != null && operation.steps.none { it.kind.mayMutateCard }) {
            throw ProfileError.NoWriteStepToGuard(operationNamed)
        }
        session.requireCredentials(operation.requires, operationNamed)
        markCredentials(context)
        Log.profile.debug { "running operation '$operationNamed' — ${operation.steps.size} steps" }

        var checkHasRun = false
        operation.steps.forEachIndexed { index, step ->
            if (beforeWriting != null && !checkHasRun && step.kind.mayMutateCard) {
                checkHasRun = true
                // OUTSIDE the `try` below, deliberately. What the caller throws
                // here is the caller's, not a step failure of ours, so it is
                // neither logged as one nor filtered through a `catch` that
                // names one of our types.
                beforeWriting.check(context.snapshot())
            }
            try {
                run(step, context)
            } catch (failure: CardError) {
                Log.profile.error("operation '$operationNamed' failed at step $index: ${failure.message}")
                throw failure
            }
        }
    }

    /**
     * Dispatches one step.
     *
     * EVERY BRANCH RE-CHECKS THE FIELDS ITS KIND NEEDS, even though the loader
     * already refuses a step that is missing one. The two checks answer to
     * different owners: the loader's protects the profile author, and this one
     * means a `ProfileStep` built in CODE — by a test, or by a host — cannot
     * reach the card half-specified. Neither is redundant with the other, and
     * the cost of both is one null check.
     */
    /**
     * Tells the session's recorder which of this context's values are passwords,
     * BEFORE any step runs.
     *
     * ## WHY THE INTERPRETER AND NOT THE TRANSPORT
     *
     * `RecordingWrapper` used to recognise a credential by the command's
     * INSTRUCTION BYTE — a denylist of three. It missed the case that matters most
     * here: a profile is free to put `${'$'}pin` into the data field of a `pso`, an
     * `mse` or a `generalAuthenticate` step, and those are different instructions
     * that were not on any list. Only this layer knows that the octets a step is
     * about to send came out of the context under a credential's name, so only
     * this layer can say so.
     *
     * ## WHICH NAMES
     *
     * The union of [ContextKey.credentialBearing] — the names this library's own
     * conveniences write a password under — and the PROFILE'S OWN credential
     * names, because `verify` and the `pace` native look their password up under
     * the credential's name and a profile chooses those freely.
     *
     * Registering a name that happens to hold something harmless costs a blanked
     * transcript entry. Missing one costs a password. The union is the direction
     * that fails safe.
     */
    private fun markCredentials(context: OperationContext) {
        for (name in ContextKey.credentialBearing + session.profile.credentials.keys) {
            context[name]?.bytesValue?.let { session.markCredentialValue(it) }
        }
    }

    private suspend fun run(step: ProfileStep, context: OperationContext) {
        when (step.kind) {
            ProfileStepKind.select -> {
                val name = step.file ?: throw ProfileError.MissingRequiredField("step.file")
                session.select(session.profile.file(name), step.expectSw, step.onSw)
            }

            ProfileStepKind.readBinary -> runReadBinary(step, context)

            ProfileStepKind.mse -> {
                val p1 = step.p1 ?: throw ProfileError.MissingRequiredField("step.p1")
                val p2 = step.p2 ?: throw ProfileError.MissingRequiredField("step.p2")
                val reference = step.keyReference ?: throw ProfileError.MissingRequiredField("step.keyRef")
                session.manageSecurityEnvironment(p1, p2, resolveBytes(reference, context))
            }

            ProfileStepKind.generalAuthenticate -> {
                val data = step.data ?: throw ProfileError.MissingRequiredField("step.data")
                val expectedLength = step.le?.let { resolveInt(it, context) } ?: DEFAULT_EXPECTED_LENGTH
                // The session returns the DYNAMIC AUTHENTICATION DATA, already
                // unwrapped from its container — the same octets the twin
                // stores, which reaches them through a response whose body it
                // replaced with them.
                val resolved = resolve(data, context)
                val response = session.generalAuthenticate(resolved.bytes, expectedLength, isLast = true)
                step.into?.let {
                    context.record(
                        it,
                        RuntimeValue.Bytes(response),
                        ValueProvenance.CardResponse(resolved.origin, ProfileStepKind.generalAuthenticate),
                    )
                }
            }

            ProfileStepKind.verify -> {
                val name = step.credential ?: throw ProfileError.MissingRequiredField("step.credential")
                val credential = session.profile.credential(name)
                // A password is read out of the context under the CREDENTIAL'S
                // OWN NAME. There is no second naming scheme to get wrong.
                val value = context[name]?.bytesValue ?: throw ProfileError.UnresolvedVariable(name)
                session.verify(credential, value)
            }

            ProfileStepKind.changeReferenceData -> {
                val p1 = step.p1 ?: throw ProfileError.MissingRequiredField("step.p1")
                val p2 = step.p2 ?: throw ProfileError.MissingRequiredField("step.p2")
                val data = step.data ?: throw ProfileError.MissingRequiredField("step.data")
                session.changeReferenceData(p1, p2, resolveBytes(data, context))
            }

            ProfileStepKind.pso -> {
                val p1 = step.p1 ?: throw ProfileError.MissingRequiredField("step.p1")
                val p2 = step.p2 ?: throw ProfileError.MissingRequiredField("step.p2")
                val data = step.data ?: throw ProfileError.MissingRequiredField("step.data")
                val expectedLength = step.le?.let { resolveInt(it, context) }
                val resolved = resolve(data, context)
                val response = session.performSecurityOperation(p1, p2, resolved.bytes, expectedLength)
                step.into?.let {
                    context.record(
                        it,
                        RuntimeValue.Bytes(response.data),
                        ValueProvenance.CardResponse(resolved.origin, ProfileStepKind.pso),
                    )
                }
            }

            ProfileStepKind.native -> {
                val name = step.native ?: throw ProfileError.MissingRequiredField("step.native")
                val operation = natives[name] ?: throw ProfileError.UnregisteredNativeOperation(name)
                // A HOST'S NATIVE OPERATION WRITES THROUGH THE PUBLIC `set`, AND
                // THIS IS WHAT STAMPS IT. `CardMutation.hostDefined` says this
                // library does not claim to know what host code DOES; the same
                // boundary here says its output is not mistaken for something the
                // card produced. This library's OWN natives record more than this,
                // from inside, which they are entitled to do because they are
                // this library's.
                context.currentStepAttribution = ValueProvenance.HostOperation(name)
                try {
                    operation.run(session, step, context)
                } finally {
                    context.currentStepAttribution = null
                }
            }
        }
    }

    /**
     * READ BINARY, over a single file or over a named group of them.
     *
     * A GROUP IS READ IN THE ORDER THE PROFILE WROTE IT, and lands in the
     * context as [RuntimeValue.ByteGroups] rather than as one concatenated blob.
     * A certificate chain is a sequence of certificates, and flattening it would
     * leave the caller to re-split what the profile had already separated.
     */
    private suspend fun runReadBinary(step: ProfileStep, context: OperationContext) {
        val name = step.file ?: throw ProfileError.MissingRequiredField("step.file")
        val into = step.into ?: throw ProfileError.MissingRequiredField("step.into")

        val group = session.profile.fileGroups[name]
        if (group != null) {
            val collected = mutableListOf<ByteArray>()
            for (member in group) {
                session.select(session.profile.file(member), step.expectSw, step.onSw)
                collected.add(readBytes(step))
            }
            context.record(into, RuntimeValue.ByteGroups(collected), ValueProvenance.CardFileContents)
        } else {
            session.select(session.profile.file(name), step.expectSw, step.onSw)
            context.record(into, RuntimeValue.Bytes(readBytes(step)), ValueProvenance.CardFileContents)
        }
    }

    private suspend fun readBytes(step: ProfileStep): ByteArray =
        if (step.readWholeFile) session.readBinaryWholeFile() else session.readBinary()

    // ── Variable resolution ──────────────────────────────────────────────
    //
    // A REFERENCE IS A DOTTED NAME LOOKUP AND NOTHING MORE. `keys.` and
    // `credentials.` read the profile; every other name reads the operation
    // context. There is no arithmetic, no concatenation and no conditional, and
    // the moment one is wanted the step becomes a native operation instead.

    /** @throws ProfileError.UnresolvedVariable naming the reference that failed. */
    internal fun resolveBytes(value: ProfileValue, context: OperationContext): ByteArray = resolve(value, context).bytes

    /** What a reference resolved to, AND WHICH BRANCH ANSWERED. */
    internal class Resolved(public val bytes: ByteArray, public val origin: ValueProvenance)

    /**
     * The same resolution as [resolveBytes], AND WHERE THE ANSWER CAME FROM.
     *
     * ## THIS IS WHERE A DOTTED ALIAS STOPS BEING ONE
     *
     * A reference is tried against PROFILE METADATA FIRST and against the
     * operation context second, and that order is load-bearing: a step naming
     * `keys.signing.ref` is sent a key reference byte even when a context entry
     * spelled exactly `keys.signing.ref` exists and holds something else. A rule
     * that compares the two SPELLINGS — as a load-time scan must, having only the
     * profile to read — sees one name and concludes the step sends what the
     * context holds.
     *
     * This function has no such problem, because it does not compare spellings:
     * it reports the branch it took. A value that came out of profile metadata is
     * [ValueProvenance.ProfileMetadata], a value that came out of the context
     * carries that entry's own recorded origin, and a literal is the profile's own
     * octets.
     *
     * The bytes returned are IDENTICAL to what [resolveBytes] returned before this
     * existed — same order of attempts, same errors, same values. Only the second
     * member of [Resolved] is new.
     *
     * @throws ProfileError.UnresolvedVariable naming the reference that failed.
     */
    internal fun resolve(value: ProfileValue, context: OperationContext): Resolved = when (value) {
        is ProfileValue.Literal ->
            Resolved(value.bytes, ValueProvenance.ProfileMetadata("a literal in the step"))
        is ProfileValue.Integer ->
            Resolved(byteArrayOf(value.value.toByte()), ValueProvenance.ProfileMetadata("an integer in the step"))
        is ProfileValue.Reference -> {
            val fromProfile = resolveProfileReference(value.name, context)?.bytesValue
            if (fromProfile != null) {
                Resolved(fromProfile, ValueProvenance.ProfileMetadata(value.name))
            } else {
                val fromContext = context[value.name]?.bytesValue
                    ?: throw ProfileError.UnresolvedVariable(value.name)
                Resolved(fromContext, context.provenanceOf(value.name))
            }
        }
    }

    /** @throws ProfileError.UnresolvedVariable naming the reference that failed. */
    internal fun resolveInt(value: ProfileValue, context: OperationContext): Int = when (value) {
        is ProfileValue.Integer -> value.value
        is ProfileValue.Literal -> value.bytes.toBigEndianInt()
        is ProfileValue.Reference ->
            resolveProfileReference(value.name, context)?.integerValue
                ?: context[value.name]?.integerValue
                ?: throw ProfileError.UnresolvedVariable(value.name)
    }

    /**
     * Reads `keys.<name>.ref`, `keys.<name>.signatureLength`,
     * `credentials.<name>.keyRef` and `credentials.<name>.length` out of the
     * profile. Null when the name is not one of those shapes, which sends the
     * caller on to the operation context.
     *
     * THE KEY SLOT IS CHOSEN BY THE CONTEXT'S [OperationContext.keyType], AND
     * THAT IS THE FIX FOR A REAL DEFECT. The predecessor put the card's key
     * reference byte in an enum's raw value and then hard-coded RSA at both call
     * sites, so a card shipping EC keys failed with no diagnosis. Here the
     * reference comes from the profile and the slot from the caller.
     */
    /**
     * The signature length of a key slot that wrote `"auto"`, read from the
     * public key of the certificate an earlier step put in the context.
     *
     * IT REFUSES RATHER THAN GUESSES. With no certificate yet, or a certificate
     * whose key is not the kind the caller asked to sign with, there is no
     * honest length to send, and a wrong one is exactly the failure `"auto"`
     * exists to remove.
     */
    private fun automaticSignatureLength(keyName: String, context: OperationContext): Int {
        val path = "keys.$keyName.${context.keyType.wireValue}.signatureLength"
        val certificate = context[ContextKey.certificate]?.bytesValue
            ?: throw ProfileError.InvalidValue(
                path,
                "\"auto\" needs the certificate read into '${ContextKey.certificate}' by an earlier step",
            )
        return CardCertificate.signatureLength(certificate, context.keyType)
            ?: throw ProfileError.InvalidValue(
                path,
                "\"auto\": the certificate's key is not ${context.keyType.wireValue}",
            )
    }

    private fun resolveProfileReference(name: String, context: OperationContext): RuntimeValue? {
        // THE SPLIT KEEPS EMPTY COMPONENTS, AND SO DOES THE TWIN'S NOW. IT IS ONE
        // GRAMMAR, WRITTEN DOWN ONCE: `docs/CARD-PROFILE.md`, "The grammar of a
        // reference name", checked at load by
        // [ProfileValue.isWellFormedReferenceName].
        //
        // The count below chooses the branch — three pieces reads the profile,
        // anything else reads the context — so what counts as a piece decides
        // which octets reach the card and which provenance is stamped. This line
        // keeps empty pieces and the twin's used to discard them, so the same
        // `keys..ref` was three pieces here and two there. The load now refuses
        // every name with an empty component, so no such name can arrive; the two
        // splits are identical anyway so that if that refusal is ever weakened,
        // both platforms move together rather than silently apart. The redundancy
        // is the point.
        val parts = name.split('.')
        if (parts.size != REFERENCE_PART_COUNT) return null
        return when (parts[0]) {
            KEYS_NAMESPACE -> {
                val slot = session.profile.key(parts[1]).slot(context.keyType)
                    ?: throw ProfileError.DanglingReference("keys.${parts[1]}", context.keyType.wireValue)
                when (parts[2]) {
                    "ref" -> RuntimeValue.Bytes(byteArrayOf(slot.reference))
                    "signatureLength" -> RuntimeValue.Integer(
                        slot.signatureLength ?: automaticSignatureLength(parts[1], context),
                    )
                    else -> throw ProfileError.UnresolvedVariable(name)
                }
            }
            CREDENTIALS_NAMESPACE -> {
                val credential = session.profile.credential(parts[1])
                when (parts[2]) {
                    "keyRef" -> RuntimeValue.Bytes(byteArrayOf(credential.keyReference))
                    "length" -> RuntimeValue.Integer(
                        credential.length ?: throw ProfileError.UnresolvedVariable(name),
                    )
                    else -> throw ProfileError.UnresolvedVariable(name)
                }
            }
            else -> null
        }
    }

    private companion object {
        /**
         * The expected length a `generalAuthenticate` step asks for when the
         * profile names none.
         *
         * spec-cite ISO 7816-4 §5.1 — the short Le ceiling, "as much as a short
         * Le can ask for". An exchange size, generic to every ISO 7816 card.
         */
        const val DEFAULT_EXPECTED_LENGTH = 256

        /** `<namespace>.<name>.<member>`. */
        const val REFERENCE_PART_COUNT = 3
        const val KEYS_NAMESPACE = "keys"
        const val CREDENTIALS_NAMESPACE = "credentials"
    }
}

/**
 * The big-endian integer a literal stands for, taken from its last eight bytes.
 *
 * Mirrors the twin's `binToInt`, including the eight-byte window: a literal
 * longer than a machine word is truncated from the LEFT rather than overflowing,
 * which is the same answer both platforms give.
 */
private fun ByteArray.toBigEndianInt(): Int {
    var accumulated = 0L
    for (byte in takeLast(Long.SIZE_BYTES)) {
        accumulated = (accumulated shl Byte.SIZE_BITS) or (byte.toLong() and 0xFF)
    }
    return accumulated.toInt()
}
