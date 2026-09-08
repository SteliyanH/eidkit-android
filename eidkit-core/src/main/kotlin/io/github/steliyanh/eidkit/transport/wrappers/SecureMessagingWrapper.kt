/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport.wrappers

import io.github.steliyanh.eidkit.protocols.SecureMessaging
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
 * **Protocol safety rests on the one-operation-at-a-time rule.** The
 * [SecureMessaging] it holds is a stateful cipher whose send-sequence counter
 * advances on every protect and every unprotect. It is never re-entered because
 * `DirectCardConnection` refuses a second concurrent `withTransport`.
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

    public val isEstablished: Boolean get() = lock.withLock { secureMessaging != null }

    /** Installs the session that PACE produced. Replacing an installed one is legal. */
    public fun install(secureMessaging: SecureMessaging): Unit = lock.withLock {
        this.secureMessaging = secureMessaging
    }

    public fun remove(): Unit = lock.withLock { secureMessaging = null }

    /**
     * Protects the command, sends it, and unprotects the answer — or passes both
     * through untouched while no session is installed.
     *
     * ## THE SESSION IS CLAIMED ONCE, UNDER THE LOCK, AND USED OUTSIDE IT
     *
     * The read and the exchange cannot both be inside [lock]: `transceive` is a
     * suspending call that waits on a card, and holding a `ReentrantLock` across
     * a suspension point is how a coroutine dispatcher deadlocks. So the
     * reference is claimed in one guarded step and the protect/send/unprotect
     * runs against THAT reference.
     *
     * **That is memory safety, and the protocol safety rests on the layer above**
     * (docs/API-NAMES.md §1.1). A concurrent [remove] during an exchange cannot
     * tear a read here, but two overlapping exchanges would still advance one
     * counter in an order nobody chose. They cannot happen, because
     * `DirectCardConnection` refuses a second concurrent `withTransport`, and
     * that refusal — not this lock — is what makes the counter well-defined.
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
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        val session = lock.withLock { secureMessaging } ?: return base.transceive(command)
        return session.unprotect(base.transceive(session.protect(command)))
    }
}
