/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

import java.util.logging.Level
import java.util.logging.Logger

/**
 * The library's log categories, mirroring the iOS twin's `Logger` extension one
 * category at a time.
 *
 * `java.util.logging` RATHER THAN `android.util.Log`, AND THAT IS THE MODULE
 * SPLIT SPEAKING. `eidkit-core` is a plain Kotlin/JVM module and nothing in it
 * may import `android.*` (war-council.yaml), so the platform logger is not
 * available here — and would make every one of these lines unreachable from a
 * JVM test besides. `java.util.logging` is in the JDK, is routed to logcat by
 * Android's own `AndroidHandler`, and costs the consuming application no
 * dependency.
 *
 * IT IS INTERNAL. Logging is not part of the mirrored surface: iOS names its
 * categories through `OSLog`, this platform through JUL, and a public logging
 * type here would be a name the contract would then have to carry on both sides
 * for no gain.
 *
 * NOTHING HERE LOGS A BODY. See [io.github.steliyanh.eidkit.transport.wrappers.LoggingWrapper]:
 * a command body on this link carries a PIN, a CAN, a PUK or a certificate.
 *
 * THREAD SAFETY: `java.util.logging.Logger` is documented as thread-safe, and
 * every property below is a `val` resolved once.
 */
internal object Log {
    private const val SUBSYSTEM = "io.github.steliyanh.eidkit"

    val cardSession: Logger = Logger.getLogger("$SUBSYSTEM.cardSession")
    val transport: Logger = Logger.getLogger("$SUBSYSTEM.transport")
    val secureMessaging: Logger = Logger.getLogger("$SUBSYSTEM.secureMessaging")
    val pace: Logger = Logger.getLogger("$SUBSYSTEM.pace")
    val profile: Logger = Logger.getLogger("$SUBSYSTEM.profile")
}

/**
 * Logs at debug level, building the message only if it will be emitted.
 *
 * The lambda matters: these call sites sit on the per-APDU path, and a library
 * that formats a string for every exchange whether or not anyone is listening
 * has made its own logging a cost the host cannot switch off.
 */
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

/** Logs at info level, lazily, for the same reason as [debug]. */
internal inline fun Logger.information(message: () -> String) {
    if (isLoggable(Level.INFO)) {
        info(message())
    }
}
