/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.profile

import java.io.InputStream

/**
 * Reads and strictly validates a card profile.
 *
 * STRICT ON PURPOSE. An unknown field or a missing required field is a hard
 * failure AT LOAD, not at first use: a malformed profile must never reach the
 * card. The `schemaVersion` is checked against
 * [CardProfile.supportedSchemaVersions] and anything outside it is rejected.
 *
 * DIVERGENCE 2, AND AN UNAVOIDABLE ONE (docs/API-NAMES.md §4). iOS has
 * `load(contentsOf: URL)`; this platform has [load] taking an [InputStream],
 * because profiles are read from APK assets, which are streams and not files.
 * Neither platform exposes a URL-taking overload, so neither has a place to grow
 * network loading behind.
 */
public object CardProfileLoader {

    /**
     * @throws ProfileError — TYPED, and the whole parser beneath it is too.
     */
    public fun load(data: ByteArray): CardProfile = TODO("Wave 2 — the loader lands with the JSON cursor")

    /**
     * DELIBERATELY UNTYPED, and this platform must not "fix" it either
     * (docs/API-NAMES.md §3.1). This does I/O. "The stream ended early" is not a
     * statement about a card profile, and forcing it into [ProfileError] would
     * mean inventing a case or flattening it into `NotValidJSON`, which would be
     * a lie. [load] taking a `ByteArray`, beside it, IS typed.
     *
     * @throws java.io.IOException from the stream.
     * @throws ProfileError from the parse, unchanged.
     */
    public fun load(stream: InputStream): CardProfile = load(stream.readBytes())

    /**
     * The EMPTY template that ships with this library.
     *
     * It validates structurally and describes nothing: no file, no credential,
     * no key, no operation. It exists so a host can see the shape, and so the
     * loader has something to be tested against that carries no card knowledge.
     *
     * DELIBERATELY UNTYPED, for the same reason as [load] above: it reads a
     * resource.
     */
    public fun template(): CardProfile {
        val stream = requireNotNull(CardProfileLoader::class.java.getResourceAsStream(templateResource)) {
            "the template profile is missing from the artifact"
        }
        return stream.use { load(it) }
    }

    /** Exposed so a test can assert the resource is actually packaged. */
    public const val templateResource: String = "/io/github/eidkit/template-profile.json"
}
