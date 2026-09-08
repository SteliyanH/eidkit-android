/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

import java.security.MessageDigest

/**
 * Compares two byte arrays in time that does not depend on where they differ.
 *
 * NOT DECORATION. This is the comparison `SecureMessaging` must use to verify
 * DO'8E', and the one that checks the PACE authentication token. Naming it
 * identically on both platforms is how a reviewer confirms both verify the same
 * way (docs/API-NAMES.md §5).
 *
 * THE OPEN ITEM THIS EXISTS FOR. The predecessor's `CardSecureMessaging.checkMac`
 * compares with `ByteArray.contentEquals`, which returns on the first differing
 * byte. The checksum it compares is chosen by whoever controls the contactless
 * link, so that comparison is a timing oracle: rejection latency leaks the
 * expected checksum a byte at a time, reducing a forgery from 2^64 to roughly
 * 8 x 256 trials. When secure messaging is ported, it uses this.
 *
 * `MessageDigest.isEqual` is the JDK primitive and has been constant-time since
 * Java 6u17. It is not reimplemented here: a hand-written loop is exactly the
 * kind of code a JIT is entitled to short-circuit.
 */
public fun constantTimeEquals(lhs: ByteArray, rhs: ByteArray): Boolean = MessageDigest.isEqual(lhs, rhs)
