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

    /**
     * The operations this library RUNS FOR A CALLER and states do not write.
     *
     * `EIDReader` has a convenience method for each of these, and each used to
     * carry a comment asserting the operation was harmless — "signing mutates
     * nothing", "Reads only, and hands back what it read. Nothing to guard." A
     * comment is not a check, and a profile that put a write into either of them
     * reached the card with no seam a host could touch, because neither method
     * took one.
     *
     * The assertion is now a LOAD-TIME REFUSAL over exactly this list
     * (`CardProfileLoader`), and both methods now take `beforeWriting` as well,
     * for the steps whose effect the profile decides and the library will not
     * guess at. [establishSession] is NOT here: it is the library's own preamble
     * rather than an operation a caller asks for, it is held to a stricter rule,
     * and it is named separately at the check.
     *
     * [changePin] and [unblockCard] are not here either, and obviously so: they
     * exist in order to write, they have carried the seam from the start, and
     * this library never claimed otherwise about them.
     */
    public val libraryVouchesNothingIsWritten: List<String> = listOf(signChallenge, readCertificateChain)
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

    /**
     * THE CONTEXT KEYS WHOSE VALUE IS A CREDENTIAL.
     *
     * A value stored under one of these is a password, and this is the library's
     * own list of the names it puts one under: `EIDReader`'s four conveniences
     * fill exactly these. It is the PROVENANCE half of transcript redaction —
     * `StepInterpreter` registers every value it finds under one of these names
     * with the recorder, so a `${'$'}pin` a profile places in a `pso`, an `mse` or
     * a `generalAuthenticate` step is blanked like any other.
     *
     * IT IS NOT THE WHOLE LIST AT RUN TIME, AND MUST NOT BE READ AS ONE. A profile
     * names its own credentials, and the `verify` and `pace` steps look their
     * password up under the CREDENTIAL'S name rather than under one of these.
     * `StepInterpreter` therefore takes the union of this list and the profile's
     * own `credentials` keys. This constant is here so that the names this library
     * itself writes are stated once, in the same file as the names it reads.
     */
    public val credentialBearing: List<String> = listOf(can, pin, puk, newPin)
}
