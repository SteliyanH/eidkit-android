/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.operations

import io.github.eidkit.profile.StepInterpreter

/**
 * The native operations this library registers by default.
 *
 * THIS IS THE HARD LINE BETWEEN DATA AND CODE. A profile step may NAME a
 * computation; it may not DESCRIBE one. `parseCardAccess`, `pace` and
 * `hashChallenge` are cryptography, so they are code registered by name — the
 * shape Open eCard's CardInfo uses, and the shape every project that tried a
 * fully general smart card DSL ended up wishing it had used.
 *
 * A host may register its own under its own names, and may replace these.
 */
public object StandardNativeOperations {
    public fun register(interpreter: StepInterpreter): Unit =
        TODO("Wave 3 — the native operations land with the protocol engines")
}
