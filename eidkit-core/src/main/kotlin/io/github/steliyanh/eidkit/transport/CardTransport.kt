/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport

/**
 * What a transport can carry, advertised upward so no layer above has to guess.
 *
 * The predecessors guessed. iOS hard-coded a read chunk size; Android branched
 * on the concrete transport class inside card logic (`is CCIDEIDDevice` ->
 * chunked, `is NFCEIDDevice` -> one extended read), which is
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 3 and produced differently
 * trimmed output on the two paths. Both are transport facts and they belong
 * here.
 *
 * [isRemovable] IS WHERE USB CCID LIVES IN THE TYPE SYSTEM. USB readers are an
 * Android-only capability, and war-council.yaml requires it be modelled as
 * something the transport ADVERTISES rather than something a layer above
 * assumes. No code above this file may ask which kind of reader is attached.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1): safe to publish. All `val`, all
 * primitives.
 */
public data class CardTransportCapabilities(
    /** Largest command APDU, in bytes, the link will carry. */
    public val maxCommandLength: Int,
    /** Largest response APDU, in bytes, the link will carry. */
    public val maxResponseLength: Int,
    /** Whether the link supports ISO 7816-4 extended length fields. */
    public val supportsExtendedLength: Boolean,
    /**
     * Whether this link can be physically disconnected mid-session: a
     * contactless field loss, or a USB reader unplugged.
     */
    public val isRemovable: Boolean = true,
)

/**
 * The bottom of the stack: exchange one command APDU for one response APDU.
 *
 * This interface is the reason EIDKit is testable. `IsoDep` needs a physical tag
 * and `NfcAdapter.ReaderCallback` needs an `Activity`, so if the only path to
 * the card were a concrete `IsoDep` there could be no JVM unit tests at all.
 * Every layer above talks to this interface and nothing else — which is why the
 * whole of `eidkit-core` is a plain Kotlin/JVM module with no Android
 * dependency, and only `eidkit-android` needs a device.
 *
 * A transport reports the card's status word faithfully. It never decides that a
 * status word is an error — that is the card session's job, because the meaning
 * of a status word depends on the loaded card profile.
 *
 * ## THE THREAD-SAFETY CONTRACT — THIS IS AN OBLIGATION, NOT AN ANNOTATION
 *
 * iOS spells this `Sendable` and the compiler collects the debt. Kotlin has no
 * such word and there is nothing to name-match, so docs/API-NAMES.md §1.1 states
 * the obligation in words and THIS PLATFORM OWES THE BEHAVIOUR. Nothing will
 * check it but review.
 *
 * A transport is BORN IN ONE CONCURRENCY DOMAIN AND USED IN ANOTHER, on the only
 * integration path this library documents. The host is handed a tag on the NFC
 * dispatch thread, wraps it here, and passes it to `EIDReader`, which runs in a
 * coroutine on some other thread. That crossing is not an edge case; it is the
 * shape of every real integration. **The JVM will publish a half-constructed
 * object to another thread and no compiler will say a word.**
 *
 * An implementation owes exactly two things:
 *
 *  1. **No unguarded mutable state.** The mechanical rule, which gets most types
 *     for free: a class whose every property is a `val` of an immutable or
 *     already-safe type is safe to publish, because the JMM guarantees
 *     visibility of final fields after construction. A class with a `var`, or
 *     with a `val` pointing at a mutable collection or a `ByteArray` it hands
 *     out, is not, and must guard it.
 *  2. **[transceive] may be CALLED from any thread, and two OVERLAPPING calls
 *     are REFUSED rather than undefined.** This clause used to read "NOT
 *     required to be correct when two calls OVERLAP … overlap is refused one
 *     layer up, by `CardConnection`". That is no longer the position on either
 *     platform. An implementation holding state that a second concurrent call
 *     would corrupt refuses that call ITSELF, with
 *     [io.github.steliyanh.eidkit.core.TransportError.SessionAlreadyInProgress]
 *     — the same value `DirectCardConnection` raises, so a host meets one rule
 *     and not two. `NFCCardTransport` and `SecureMessagingWrapper` both do; the
 *     four pure decorators hold nothing to corrupt and simply forward, so the
 *     refusal reaches the caller from whichever stage in the chain owns state.
 *     It moved because each of those types has a public constructor and a
 *     public [transceive]: an assertion may not rest on a collaborator the
 *     caller can decline to use. MEMORY safety and protocol reentrancy are
 *     still two different claims and are constantly confused — but "undefined
 *     under overlap" is no longer the answer to the second one. A card is a
 *     single-session device and nothing here changes that; only who enforces
 *     it has changed.
 *
 * Exactly THREE types in this library carry an assertion no compiler can check.
 * All three rest on a platform type with no documented thread safety. Two of
 * them now guarantee the single owner THEMSELVES; the third still rests on
 * `DirectCardConnection` above it, which is a recorded open item argued in
 * `UsbCCIDBulkLink`'s KDoc and in docs/API-NAMES.md §1.1a:
 *
 *  1. `NFCCardTransport` in `eidkit-android` (an ordinary Java `IsoDep` object
 *     with no thread-safety documentation, the exact position CoreNFC leaves
 *     iOS in);
 *  2. `SecureMessagingWrapper` (it guards a `SecureMessaging` that deliberately
 *     does NOT claim shareability);
 *  3. `UsbCCIDBulkLink` in `eidkit-android` (`UsbDeviceConnection` has no
 *     thread-safety documentation either). **This one was RAISED as a review
 *     question and then reviewed and approved**, which is the process §1.1
 *     describes working rather than being bypassed; the count moved with it, in
 *     both repositories' manifests, in the same review.
 *
 * The iOS twin ships TWO, not three: it has no CCID transport to carry the
 * third, because CoreNFC is contactless-only. The count is per repository and
 * the manifests state both numbers.
 *
 * **A FOURTH ASSERTION APPEARING IN EITHER REPOSITORY IS A REVIEW QUESTION, NOT
 * A DETAIL.** The count exists so that a further one cannot become uncounted.
 */
public interface CardTransport {
    public val capabilities: CardTransportCapabilities

    /**
     * PLAIN, UNTYPED FAILURE, AND THAT IS A DECISION (docs/API-NAMES.md §3.1).
     *
     * Everything on the public surface that can be given one error domain, has
     * one: the profile loader raises only `ProfileError`, the APDU codec only
     * `TransportError`, PACE and secure messaging only `CardError`. This one
     * genuinely spans two domains, and both candidate annotations were rejected
     * for a stated reason.
     *
     * `TransportError` alone is wrong because the decorator chain is not a
     * transport-only stack: `SecureMessagingWrapper` sits inside it and raises
     * `CardError.SecureMessagingChecksumMismatch` when a card's DO'8E' does not
     * verify, which is not a transport failure.
     *
     * `CardError` is the domain that CONTAINS the other, so it is the widening
     * the taxonomy would allow — but it changes the VALUES callers observe, from
     * `TransportError.CommandTooLong` to `CardError.Transport(CommandTooLong)`.
     * Tests exist on iOS specifically to assert that a `TransportError` reaches
     * the caller UNCHANGED, and this platform owes the same property.
     *
     * @throws io.github.steliyanh.eidkit.core.TransportError for link failures.
     * @throws io.github.steliyanh.eidkit.core.CardError from the secure messaging stage.
     */
    public suspend fun transceive(command: CommandAPDU): ResponseAPDU
}

/**
 * A transport that wraps another transport.
 *
 * Each wrapper implements exactly one piece of ISO 7816-4 plumbing that would
 * otherwise be an `if` inside every call site. Wrapping order, outermost last:
 *
 * ```
 * RawTransport                    IsoDep / CCID / test double
 *   ExtendedLengthAdapter         negotiates length against capabilities
 *     GetResponseWrapper          61xx GET RESPONSE, bounded
 *       WrongLengthRetryWrapper   6Cxx retry with the length the card asked for
 *         SecureMessagingWrapper  installed once, after PACE succeeds
 *           LoggingWrapper
 *             RecordingWrapper    logical (post-unwrap) transcripts
 * ```
 *
 * Two things this buys that inline handling does not. Secure messaging becomes
 * structurally impossible to forget: both predecessors did
 * `cardSecureMessaging?.let { ... }` on every send, and a single call site that
 * omitted it would have put an APDU on the wire in the clear. And chunked reads
 * become a transport concern rather than card logic.
 *
 * Secure messaging is deliberately OUTSIDE GET RESPONSE, because the
 * implementations this is extracted from ran their 61xx loop against the raw
 * link and only then unwrapped. Reversing that would change the bytes on the
 * wire.
 *
 * THE THREAD-SAFETY OBLIGATION IS INHERITED FROM [CardTransport] AND IS NOT
 * RESTATED. A chain of wrappers is ONE value the host hands across a boundary;
 * one non-publishable wrapper sinks the whole stack.
 */
public interface CardTransportWrapper : CardTransport {
    public val base: CardTransport

    override val capabilities: CardTransportCapabilities
        get() = base.capabilities
}
