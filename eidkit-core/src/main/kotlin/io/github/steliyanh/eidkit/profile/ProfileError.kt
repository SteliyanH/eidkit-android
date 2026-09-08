/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.profile

import io.github.steliyanh.eidkit.core.StatusWord

/**
 * Everything the profile loader, the profile accessors and the step interpreter
 * can raise. Mirrors `ProfileError` in the iOS twin, case for case.
 *
 * THE LOADER IS STRICT ON PURPOSE. An unknown field or a missing required field
 * is a hard failure AT LOAD, not at first use: a malformed profile must never
 * reach the card. A profile that redirects which file a certificate is read from
 * is security-relevant, so it is treated as code for review purposes.
 */
public sealed class ProfileError(message: String) : Exception(message) {

    public class NotValidJSON(public val reason: String) : ProfileError("not valid JSON: $reason")

    public class MissingRequiredField(public val path: String) : ProfileError("missing required field at $path")

    public class WrongType(public val path: String, public val expected: String) :
        ProfileError("$path should be $expected")

    public class UnknownField(public val path: String) : ProfileError("unknown field at $path")

    public class InvalidValue(public val path: String, public val reason: String) :
        ProfileError("invalid value at $path: $reason")

    public class UnsupportedSchemaVersion(public val found: String, public val supported: String) :
        ProfileError("schema version $found is outside the supported range $supported")

    public class DanglingReference(public val path: String, public val name: String) :
        ProfileError("$path refers to '$name', which the profile does not define")

    public class UnresolvedVariable(public val name: String) : ProfileError("cannot resolve \$$name")

    public class UndefinedOperation(public val name: String) :
        ProfileError("the profile defines no operation named '$name'")

    public class RequiredCapabilityMissing(public val capability: String) :
        ProfileError("the profile requires the capability '$capability'")

    public class UnregisteredNativeOperation(public val name: String) :
        ProfileError("no native operation is registered as '$name'")

    /**
     * A caller supplied a [PreWriteCheck] for an operation in which every step is
     * one this library can promise leaves the card as it found it, so the check
     * could never have run.
     *
     * Raised BEFORE the connection is taken. A check that silently never fires
     * is worse than no check at all: the caller believes it aborted the write
     * that never happened, and would believe it just as firmly about a write
     * that did. Naming the operation is the whole of the diagnosis.
     */
    public class NoWriteStepToGuard(public val operation: String) :
        ProfileError(
            "operation '$operation' has no step this library cannot vouch for, " +
                "so the supplied pre-write check could never run",
        )

    public class UnexpectedStatusWord(
        public val operation: String,
        public val step: Int,
        public val statusWord: StatusWord,
    ) : ProfileError("operation '$operation' step $step returned $statusWord")
}
