/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.operations

/**
 * The operation names `EIDReader`'s convenience methods look up in the profile.
 *
 * WIRE FORMAT. These strings appear in profile JSON that both platforms parse.
 */
public object StandardOperation {
    public const val establishSession: String = "establishSession"
    public const val signChallenge: String = "signChallenge"
    public const val changePin: String = "changePin"
    public const val unblockCard: String = "unblockCard"
    public const val readCertificateChain: String = "readCertificateChain"

    public val all: List<String> = listOf(
        establishSession,
        signChallenge,
        changePin,
        unblockCard,
        readCertificateChain,
    )
}

/** WIRE FORMAT: the native operations a profile step may name. */
public object NativeOperationName {
    public const val parseCardAccess: String = "parseCardAccess"
    public const val pace: String = "pace"
    public const val hashChallenge: String = "hashChallenge"

    public val all: List<String> = listOf(parseCardAccess, pace, hashChallenge)
}

/** WIRE FORMAT: the context variable names a profile may read and write. */
public object ContextKey {
    public const val can: String = "can"
    public const val pin: String = "pin"
    public const val puk: String = "puk"
    public const val newPin: String = "newPin"
    public const val challenge: String = "challenge"
    public const val cardAccess: String = "cardAccess"
    public const val hashedChallenge: String = "hashedChallenge"
    public const val signedChallenge: String = "signedChallenge"
    public const val certificate: String = "certificate"
    public const val certificateChain: String = "certificateChain"
}
