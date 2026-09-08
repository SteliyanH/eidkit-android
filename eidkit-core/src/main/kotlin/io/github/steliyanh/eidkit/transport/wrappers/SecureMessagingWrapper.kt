/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport.wrappers

import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.protocols.SecureMessaging
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportWrapper
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Protects every command and unprotects every response, once PACE has installed
 * keys into it.
 *
 * PRESENT FROM THE START AND INERT UNTIL INSTALLED. That is what makes "protect
 * every command after PACE" a structural property instead of a convention every
 * call site has to remember. The predecessors both wrote
 * `cardSecureMessaging?.let { ... }` inside `send()`; one call site that forgot
 * would have put an APDU on the wire in the clear, and nothing would have said
 * so.
 *
 * ## THREAD SAFETY — ASSERTION 2 OF THE THREE NO COMPILER CAN CHECK
 *
 * This type is safe to publish, and it carries an assertion. Two claims, which
 * must be kept apart (docs/API-NAMES.md §1.1):
 *
 * **Memory safety is guaranteed outright.** The single mutable field — the
 * installed [SecureMessaging], or none — is read and written only under [lock],
 * at all four sites: [install], [remove], [isEstablished] and [transceive].
 * Nothing a caller does can produce a torn read.
 *
 * **PROTOCOL SAFETY RESTS ON THIS FILE NOW, AND IT USED TO REST ON ANOTHER
 * TYPE.** It said the send-sequence counter was well defined because
 * `DirectCardConnection` refuses a second concurrent `withTransport`. That is
 * true, and it is not this class's property: [transceive] and this constructor
 * are both public, and a host is under no obligation to reach this wrapper
 * through that connection. Two overlapping calls then advance one counter from
 * two threads — on this platform an unsynchronised read-modify-write of a field
 * the JMM makes no promise about, and a channel that emits SSC n+1 and n+2 in an
 * order nobody chose.
 *
 * So the refusal lives HERE: the session is CLAIMED for the duration of the
 * exchange and a second concurrent [transceive] is refused with
 * [TransportError.SessionAlreadyInProgress] — the same refusal
 * `DirectCardConnection` already makes, with the same meaning, moved to the type
 * that needs it. Queueing was the alternative and is worse: it would ACCEPT two
 * commands in an order nobody chose, which is the thing that breaks a card,
 * with a lock around it.
 *
 * ## WHY `SecureMessaging` ITSELF MUST NOT CLAIM TO BE SHAREABLE
 *
 * A deliberate refusal rather than an omission, on both platforms. Locking its
 * fields individually would buy memory safety and advertise a thread safety it
 * would still not have: two overlapping protects would emit commands carrying
 * SSC n+1 and n+2 in an order nobody chose — memory-safe and protocol-dead. A
 * type that is safe to SHARE but not safe to USE concurrently should not claim
 * the guarantee. So it does not, and the assertion lands here, one level up, on
 * the wrapper that actually carries it across a boundary.
 */
public class SecureMessagingWrapper(override val base: CardTransport) : CardTransportWrapper {

    private val lock = ReentrantLock()
    private var secureMessaging: SecureMessaging? = null

    /**
     * Whether an exchange is in flight. NOT a convenience: it is the whole of
     * what makes the claim above true rather than hopeful.
     */
    private var isExchanging = false

    public val isEstablished: Boolean get() = lock.withLock { secureMessaging != null }

    /**
     * Installs the session keys PACE derived. Replacing an installed one is legal:
     * PACE may run twice in one session, first with a card access number and then,
     * over that channel, with a PIN.
     *
     * ## IT TAKES KEY MATERIAL AND NOT A [SecureMessaging], AND THAT IS THE FIX
     *
     * It used to take one, publicly, which meant a caller could hold the reference
     * and install the SAME object into a second wrapper. Each wrapper then applied
     * its own exclusion flag, both were satisfied at once, and both mutated one
     * send sequence counter — the race the thread-safety claim above exists to
     * deny, sitting inside the change that was made to make that claim true.
     *
     * The instance is CONSTRUCTED HERE, under the lock, and never handed out. No
     * second reference to it exists anywhere, so the exclusion this class enforces
     * covers every access to the state it protects.
     */
    public fun install(algorithm: SecureMessagingAlgorithm, ksenc: ByteArray, ksmac: ByteArray, ssc: ByteArray) {
        lock.withLock { secureMessaging = SecureMessaging(algorithm, ksenc, ksmac, ssc) }
    }

    public fun remove(): Unit = lock.withLock { secureMessaging = null }

    /**
     * Protects the command, sends it, and unprotects the answer — or passes both
     * through untouched while no session is installed.
     *
     * ## THE EXCHANGE IS CLAIMED AND THE SESSION READ AS ONE STEP
     *
     * The read and the exchange cannot both be inside [lock]: `transceive`
     * suspends waiting on a card, and holding a `ReentrantLock` across a
     * suspension point is how a coroutine dispatcher deadlocks. So exclusion is
     * a FLAG taken under the lock and released under it, which achieves what
     * holding it would and costs nothing — and the protect/send/unprotect then
     * runs against a reference no other caller can be using.
     *
     * The pass-through path is claimed too, deliberately. Before PACE there is
     * no counter to break, but there is still one card and one link, and a rule
     * that applies only sometimes is one a caller cannot reason about.
     *
     * ## AN UNPROTECTED COMMAND IS NOT AN ERROR HERE
     *
     * Before PACE there is no session and every command is in the clear. The
     * stage is present from the start and inert until [install], which is what
     * makes "protect every command after PACE" a structural property rather than
     * something each call site has to remember.
     *
     * @throws io.github.steliyanh.eidkit.core.CardError from the protection and the
     *   verification, and `TransportError` from the link and the codec.
     * @throws TransportError.SessionAlreadyInProgress when another exchange is
     *   in flight on this wrapper. A card is a single-session device and the
     *   counter is a single sequence; there is no correct second answer to give
     *   a concurrent caller, so it is refused rather than queued.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        val session = lock.withLock {
            if (isExchanging) throw TransportError.SessionAlreadyInProgress
            isExchanging = true
            secureMessaging
        }
        try {
            if (session == null) return base.transceive(command)
            return session.unprotect(base.transceive(session.protect(command)))
        } finally {
            lock.withLock { isExchanging = false }
        }
    }
}
