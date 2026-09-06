/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.profile

import io.github.eidkit.session.CardSession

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

    public val bytesValue: ByteArray? get() = (this as? Bytes)?.value
    public val groupsValue: List<ByteArray>? get() = (this as? ByteGroups)?.value
    public val textValue: String? get() = (this as? Text)?.value
    public val integerValue: Int? get() = (this as? Integer)?.value
}

/**
 * The values an operation reads from and writes into.
 *
 * [keyType] HAS NO DEFAULT, on purpose. The iOS predecessor hard-coded `.rsa` at
 * both call sites (`EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 9), so a card
 * shipping EC keys would have broken silently.
 *
 * THREAD SAFETY: NOT publishable. Constructed inside a `withTransport` body,
 * mutated by one interpreter on one coroutine, discarded when the body returns.
 */
public class OperationContext(public val keyType: CardKeyType, values: Map<String, RuntimeValue> = emptyMap()) {
    private val storage: MutableMap<String, RuntimeValue> = values.toMutableMap()

    public val values: Map<String, RuntimeValue> get() = storage.toMap()

    public operator fun get(key: String): RuntimeValue? = storage[key]

    public operator fun set(key: String, value: RuntimeValue) {
        storage[key] = value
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
 * Executes a profile's step lists.
 *
 * THIS IS WHERE `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 ROWS 1 AND 4 ARE
 * SETTLED. CAN-to-PIN chaining lived in three different Android ViewModels and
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
     * @throws ProfileError.UndefinedOperation, .UnregisteredNativeOperation,
     *   .UnresolvedVariable, .UnexpectedStatusWord
     * @throws io.github.eidkit.core.CardError from the card.
     * @throws io.github.eidkit.core.TransportError from the link, UNCHANGED.
     */
    public suspend fun run(operationNamed: String, context: OperationContext): Unit =
        TODO("Wave 2 — the interpreter lands with the card session")
}
