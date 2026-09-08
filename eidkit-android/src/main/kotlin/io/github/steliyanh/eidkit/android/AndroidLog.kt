/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import java.util.logging.Level
import java.util.logging.Logger

/**
 * The transport log category, under the SAME logger name `eidkit-core` uses.
 *
 * `io.github.steliyanh.eidkit.core.Log` is `internal` and modules do not share `internal`,
 * so this module cannot call it. What it can do is ask
 * `java.util.logging.Logger` for the identical NAME, which returns the identical
 * instance — so a host that raises the level of `io.github.steliyanh.eidkit.transport`
 * gets both modules and does not have to learn that there are two.
 *
 * This is `java.util.logging` and not `android.util.Log` for the same reason the
 * core one is: a line routed through the JDK logger is reachable from a JVM unit
 * test, and `AndroidHandler` forwards it to logcat at no cost to the host.
 *
 * NOTHING HERE LOGS A BODY. A command body on this link carries a PIN, a CAN, a
 * PUK or a certificate.
 *
 * THREAD SAFETY: `Logger` is documented thread-safe and the property is a `val`
 * resolved once.
 */
internal object AndroidLog {
    val transport: Logger = Logger.getLogger("io.github.steliyanh.eidkit.transport")
}

/** Logs at debug level, building the message only if it will be emitted. */
internal inline fun Logger.debug(message: () -> String) {
    if (isLoggable(Level.FINE)) {
        fine(message())
    }
}

/** Logs at error level. Always built: an error line is rare and always wanted. */
internal fun Logger.error(message: String) {
    if (isLoggable(Level.SEVERE)) {
        severe(message)
    }
}
