/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardProfile
import io.github.steliyanh.eidkit.profile.CardProfileLoader
import io.github.steliyanh.eidkit.profile.ProfileError
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportCapabilities
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import org.junit.Assert.fail
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * A transport that answers from a script.
 *
 * THIS TYPE IS THE REASON THE LIBRARY HAS TESTS AT ALL. `IsoDep` needs a
 * physical tag and `NfcAdapter.ReaderCallback` needs an `Activity`, so if the
 * only path to a card were a concrete transport there could be no JVM unit test
 * of any layer above it. The injectable seam was a design constraint, not a
 * convenience.
 *
 * IT OWES WHAT A REAL TRANSPORT OWES (docs/API-NAMES.md §1.1) and discharges it
 * the same way the shipping ones do: the script and the log of sent commands
 * live inside the lock, so nothing here is asserted where it could be held.
 */
class ScriptedCardTransport(
    script: List<Exchange>,
    override val capabilities: CardTransportCapabilities = CardTransportCapabilities(
        maxCommandLength = 65535,
        maxResponseLength = 65536,
        supportsExtendedLength = true,
        isRemovable = false,
    ),
) : CardTransport {

    /** One scripted answer: a response, or a failure to raise instead. */
    class Exchange private constructor(val response: ResponseAPDU?, val failure: Throwable?) {
        constructor(response: ResponseAPDU) : this(response, null)

        companion object {
            fun failing(failure: Throwable): Exchange = Exchange(null, failure)
        }
    }

    private val lock = ReentrantLock()
    private val remaining = ArrayDeque(script)
    private val log = mutableListOf<CommandAPDU>()

    /** A snapshot, oldest first. */
    val sent: List<CommandAPDU> get() = lock.withLock { log.toList() }

    val isScriptExhausted: Boolean get() = lock.withLock { remaining.isEmpty() }

    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        // Record and consume as ONE step, so a concurrent caller cannot see the
        // command logged against the wrong scripted answer.
        val exchange = lock.withLock {
            log.add(command)
            remaining.removeFirstOrNull()
        } ?: throw TransportError.NotConnected

        exchange.failure?.let { throw it }
        return checkNotNull(exchange.response)
    }
}

/** A transport whose every answer is the same. Used where a script would be noise. */
class ConstantCardTransport(
    private val answer: () -> ResponseAPDU,
    override val capabilities: CardTransportCapabilities = CardTransportCapabilities(
        maxCommandLength = 65535,
        maxResponseLength = 65536,
        supportsExtendedLength = true,
        isRemovable = false,
    ),
) : CardTransport {
    private val lock = ReentrantLock()
    private var count = 0

    /** How many commands have reached it. Behind the lock, like everything else here. */
    val exchangeCount: Int get() = lock.withLock { count }

    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        lock.withLock { count += 1 }
        return answer()
    }
}

// every test needs, and the only one this helper knows.
// spec-cite ISO 7816-4 §5.1.3 — 9000, normal processing. The one status word
// every test needs, and the only one this helper knows.
/** A success response: the given body, and the normal-processing status word. */
fun success(data: ByteArray = ByteArray(0)): ResponseAPDU = ResponseAPDU(data, StatusWord.success)

/** A response carrying only a status word, built from its combined value. */
fun statusOnly(value: Int): ResponseAPDU = ResponseAPDU(ByteArray(0), StatusWord(value))

/**
 * A byte array built from unsigned values, so a test never writes a byte
 * literal.
 *
 * EVERY TEST IN THIS MODULE BUILDS ITS DATA RATHER THAN WRITING IT.
 * `tools/no-card-constants.sh` forbids an unexplained multi-byte literal in
 * source, and test data has no more right to one than shipped code does — the
 * gate would be worth nothing if the way past it were to put the constant in a
 * test. Where a real ISO 7816-4 value is genuinely needed, it is written once
 * with a `spec-cite` marker naming the clause.
 */
fun bytes(vararg values: Int): ByteArray = ByteArray(values.size) { values[it].toByte() }

/** A filler array of one repeated value: a body whose CONTENT never matters. */
fun filler(size: Int, value: Int = FILLER_BYTE): ByteArray = ByteArray(size) { value.toByte() }

/** An arbitrary non-zero filler value. It means nothing and identifies nothing. */
private const val FILLER_BYTE = 0xAA

/**
 * Profile fixtures.
 *
 * **EVERY VALUE HERE IS INVENTED AND BELONGS TO NO CARD.** This repository
 * forbids a real file identifier, path, key reference or status-word meaning
 * anywhere in this repository, fixtures included, and forbids recorded
 * transcripts for the same reason: a recording from a real card encodes exactly
 * those values.
 *
 * The identifiers below were made up for this file. They are still SHAPED like
 * card knowledge, which is what `tools/no-card-constants.sh` forbids and rightly
 * so — a gate that recognised "invented" would recognise nothing. So each one is
 * named in `tools/constants-allowlist.txt`, by exact path and exact value, with
 * the reason recorded there rather than argued here. Adding a new identifier to
 * this fixture means adding a line to that file, on purpose: the friction is
 * what stops a real value arriving quietly among the invented ones.
 */
object Fixtures {

    const val EMPTY_TEMPLATE: String = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "0.0.0",
      "card": { "id": "template", "name": "Empty card profile template" },
      "files": {},
      "fileGroups": {},
      "credentials": {},
      "keys": {},
      "statusWords": {},
      "operations": {}
    }
    """

    /** A complete, entirely fictional card. */
    const val EXAMPLE_CARD: String = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "1.2.3",
      "card": { "id": "example-card", "name": "Example national identity card" },
      "files": {
        "rootDirectory": { "select": "MF" },
        "parameterFile": { "select": "FID", "id": "FA11", "under": "rootDirectory" },
        "signingApp": { "select": "DF", "id": "A5" },
        "holderCert": { "select": "PATH", "path": "B1" },
        "issuerCertOne": { "select": "PATH", "path": "B2" },
        "issuerCertTwo": { "select": "PATH", "path": "B3" }
      },
      "fileGroups": {
        "issuerChain": ["issuerCertOne", "issuerCertTwo"]
      },
      "credentials": {
        "accessNumber": { "type": "PACE", "keyRef": "F1", "length": 6 },
        "userPin": { "type": "PACE", "keyRef": "F2", "length": 6 },
        "resetCode": { "type": "PACE", "keyRef": "F3", "length": 8 }
      },
      "keys": {
        "signing": {
          "rsa": { "ref": "E1", "signatureLength": 512 },
          "ec": { "ref": "E2", "signatureLength": 256 }
        }
      },
      "statusWords": {
        "6F01": { "error": "custom", "name": "EXAMPLE_CARD_ASLEEP" },
        "63C?": { "error": "wrongPin" }
      },
      "operations": {
        "establishSession": {
          "steps": [
            { "op": "readBinary", "file": "parameterFile", "into": "cardAccess" },
            { "op": "native", "native": "parseCardAccess" },
            { "op": "native", "native": "pace", "credential": "accessNumber" },
            { "op": "native", "native": "pace", "credential": "userPin" }
          ]
        },
        "signChallenge": {
          "requires": ["pace:userPin"],
          "steps": [
            { "op": "readBinary", "file": "holderCert", "into": "certificate", "wholeFile": true },
            { "op": "readBinary", "file": "issuerChain", "into": "certificateChain", "wholeFile": true },
            { "op": "native", "native": "hashChallenge" },
            { "op": "select", "file": "signingApp" },
            { "op": "mse", "p1": "41", "p2": "A1", "keyRef": "${'$'}keys.signing.ref" },
            { "op": "pso", "p1": "AE", "p2": "AA",
              "data": "${'$'}hashedChallenge", "le": "${'$'}keys.signing.signatureLength",
              "into": "signedChallenge" }
          ]
        },
        "changePin": {
          "requires": ["pace:userPin"],
          "steps": [
            { "op": "changeReferenceData", "p1": "A1", "p2": "A7", "data": "${'$'}newPin" }
          ]
        },
        "unblockCard": {
          "requires": ["pace:resetCode"],
          "steps": [
            { "op": "changeReferenceData", "p1": "A1", "p2": "A7", "data": "${'$'}newPin" }
          ]
        },
        "readCertificateChain": {
          "requires": ["pace:userPin"],
          "steps": [
            { "op": "readBinary", "file": "holderCert", "into": "certificate", "wholeFile": true },
            { "op": "readBinary", "file": "issuerChain", "into": "certificateChain", "wholeFile": true }
          ]
        }
      }
    }
    """

    /**
     * A profile whose only operation is a single native step, so the native
     * registry can be tested with no card traffic at all.
     */
    const val NATIVE_ONLY: String = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "1.0.0",
      "card": { "id": "native-only", "name": "Native dispatch fixture" },
      "files": {},
      "fileGroups": {},
      "credentials": {},
      "keys": {},
      "statusWords": {},
      "operations": {
        "establishSession": {
          "steps": [ { "op": "native", "native": "parseCardAccess" } ]
        }
      }
    }
    """

    /**
     * One operation, guarded by a credential, whose only step is native. It
     * exists so the PRECONDITION can be tested passing as well as failing —
     * without a card, which the card-touching step kinds still need.
     */
    const val REQUIRING_NATIVE: String = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "1.0.0",
      "card": { "id": "guarded", "name": "Precondition fixture" },
      "files": {},
      "fileGroups": {},
      "credentials": { "userPin": { "type": "PACE", "keyRef": "F2", "length": 6 } },
      "keys": {},
      "statusWords": {},
      "operations": {
        "guarded": {
          "requires": ["pace:userPin"],
          "steps": [ { "op": "native", "native": "parseCardAccess" } ]
        }
      }
    }
    """

    /** Three native steps, so step ORDER can be observed. */
    const val THREE_NATIVES: String = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "1.0.0",
      "card": { "id": "ordered", "name": "Step order fixture" },
      "files": {},
      "fileGroups": {},
      "credentials": {},
      "keys": {},
      "statusWords": {},
      "operations": {
        "establishSession": {
          "steps": [
            { "op": "native", "native": "parseCardAccess" },
            { "op": "native", "native": "pace" },
            { "op": "native", "native": "hashChallenge" }
          ]
        }
      }
    }
    """

    /** A key with one slot, so the missing one can be asked for. */
    const val RSA_ONLY: String = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "1.0.0",
      "card": { "id": "one-slot", "name": "Single key slot fixture" },
      "files": {},
      "fileGroups": {},
      "credentials": {},
      "keys": { "signing": { "rsa": { "ref": "E1", "signatureLength": 512 } } },
      "statusWords": {},
      "operations": {}
    }
    """

    /**
     * The example card, with its two PACE credentials RENAMED to the context
     * keys `EIDReader`'s convenience methods write.
     *
     * **THAT RENAME IS THE CONTRACT BETWEEN A PROFILE AND THE FOUR CONVENIENCE
     * METHODS, and it is worth stating because nothing enforces it.** The native
     * `pace` step reads its password out of the context under THE CREDENTIAL'S
     * OWN NAME, and `signChallenge(pin:)` writes it under `ContextKey.pin`. A
     * profile whose credential is called something else still works — through
     * `EIDReader.run`, where the caller fills the context itself — but its PACE
     * step is SKIPPED by `signChallenge`, and the operation is then refused by
     * the credential gate rather than failing on the card. Both platforms behave
     * this way.
     *
     * Derived by mutation rather than written out, so it carries no identifier
     * of its own and cannot drift away from [EXAMPLE_CARD].
     */
    val CEREMONY_CARD: String
        get() = mutating(mutating(EXAMPLE_CARD, "accessNumber", ContextKey.can), "userPin", ContextKey.pin)

    fun profile(json: String): CardProfile = CardProfileLoader.load(json.toByteArray(Charsets.UTF_8))

    /** Replaces one JSON fragment, to build a deliberately broken profile. */
    fun mutating(json: String, replace: String, with: String): String {
        require(json.contains(replace)) { "fixture mutation target not found: $replace" }
        return json.replace(replace, with)
    }

    // ── Editing a step list STRUCTURALLY ─────────────────────────────────
    //
    // `mutating` is textual, which is enough to rename a thing or delete a
    // line and is not enough to REORDER one. `SignedValueProvenanceTest` loads
    // every ordering of the signing step list, so it needs the list as a list.
    //
    // These read the fixture's own steps out and put them back; nothing is
    // typed out again, so no test that uses them names a file identifier, a key
    // reference or a command parameter. Mirrors the twin's `HostileProfile`,
    // which does the same thing through `JSONSerialization` — Kotlin has no
    // JSON parser on this test classpath, and adding a dependency to a test in
    // order to move six strings around would be the larger change.

    /** The span of [operation]'s `steps` array in [json], brackets included. */
    private fun stepsRange(json: String, operation: String = StandardOperation.signChallenge): IntRange {
        val at = json.indexOf("\"$operation\"")
        require(at >= 0) { "the fixture defines no $operation" }
        val open = json.indexOf('[', json.indexOf("\"steps\"", at))
        var depth = 0
        for (index in open until json.length) {
            when (json[index]) {
                '[', '{' -> depth++
                ']', '}' -> {
                    depth--
                    if (depth == 0) return open..index
                }
            }
        }
        error("the fixture's step list is not terminated")
    }

    /** The step objects of [block], each as the JSON text the fixture holds. */
    private fun splitSteps(block: String): List<String> {
        val steps = mutableListOf<String>()
        var depth = 0
        var start = 0
        block.forEachIndexed { index, character ->
            when (character) {
                '{' -> {
                    if (depth == 0) start = index
                    depth++
                }
                '}' -> {
                    depth--
                    if (depth == 0) steps += block.substring(start, index + 1)
                }
                else -> Unit
            }
        }
        return steps
    }

    /** [EXAMPLE_CARD]'s `signChallenge` steps, one JSON object per entry. */
    fun signingSteps(): List<String> = stepsOf(EXAMPLE_CARD)

    /** [EXAMPLE_CARD] with its `signChallenge` steps replaced by [steps]. */
    fun withSigningSteps(steps: List<String>): String = withSteps(EXAMPLE_CARD, steps = steps)

    /**
     * The same, over ANY fixture and ANY operation.
     *
     * `RuntimeProvenanceTest` attacks [CEREMONY_CARD] rather than [EXAMPLE_CARD],
     * because its attacks have to REACH A CARD: the ceremony fixture is the one
     * whose PACE credentials are named after the context keys the convenience
     * methods fill, so `EIDReader.signChallenge` can actually run it end to end.
     * Same editing, two parameters. Mirrors the twin's
     * `HostileProfile.edited(_:_:)`.
     */
    fun stepsOf(json: String, operation: String = StandardOperation.signChallenge): List<String> =
        splitSteps(json.substring(stepsRange(json, operation)))

    fun withSteps(json: String, operation: String = StandardOperation.signChallenge, steps: List<String>): String =
        json.replaceRange(stepsRange(json, operation), steps.joinToString(",\n", "[\n", "\n]"))

    /** One string-valued field of a step, read out of its JSON text. */
    fun field(step: String, name: String): String? =
        Regex("\"$name\"\\s*:\\s*\"([^\"]*)\"").find(step)?.groupValues?.get(1)

    /**
     * The load must fail with [ProfileError.InvalidValue], and its path is
     * returned. Shared by the two suites that attack a profile, the way the
     * twin's `HostileProfile.refusedPath` is.
     */
    fun refusedPath(json: String): String {
        try {
            profile(json)
        } catch (refusal: ProfileError.InvalidValue) {
            return refusal.path
        }
        fail("the profile was accepted; expected a load-time refusal")
        return ""
    }
}

/**
 * Certificates that carry a real public key and nothing else true: the names
 * are invented, the validity is the epoch, and the signature is not one. For
 * tests that need a key SIZE off a certificate, such as `"signatureLength":
 * "auto"`.
 */
object SyntheticCertificates {
    /** Small, so the suite stays fast; nothing under test depends on the size. */
    const val RSA_OCTETS = 128

    fun rsa(): ByteArray {
        val generator = org.bouncycastle.crypto.generators.RSAKeyPairGenerator()
        generator.init(
            org.bouncycastle.crypto.params.RSAKeyGenerationParameters(
                java.math.BigInteger.valueOf(65537),
                java.security.SecureRandom(),
                RSA_OCTETS * Byte.SIZE_BITS,
                12,
            ),
        )
        return certificate(
            org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                generator.generateKeyPair().public,
            ),
        )
    }

    fun ec(curve: String): ByteArray {
        val oid = org.bouncycastle.asn1.x9.ECNamedCurveTable.getOID(curve)
        val generator = org.bouncycastle.crypto.generators.ECKeyPairGenerator()
        generator.init(
            org.bouncycastle.crypto.params.ECKeyGenerationParameters(
                org.bouncycastle.crypto.params.ECNamedDomainParameters(
                    oid,
                    org.bouncycastle.asn1.x9.ECNamedCurveTable.getByOID(oid),
                ),
                java.security.SecureRandom(),
            ),
        )
        return certificate(
            org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(
                generator.generateKeyPair().public,
            ),
        )
    }

    private fun certificate(key: org.bouncycastle.asn1.x509.SubjectPublicKeyInfo): ByteArray {
        val name = org.bouncycastle.asn1.x500.X500Name("CN=Invented Holder")
        val builder = org.bouncycastle.cert.X509v3CertificateBuilder(
            name,
            java.math.BigInteger.ONE,
            java.util.Date(0),
            java.util.Date(0),
            name,
            key,
        )
        return builder.build(UnsignedContentSigner).encoded
    }

    private object UnsignedContentSigner : org.bouncycastle.operator.ContentSigner {
        override fun getAlgorithmIdentifier() = org.bouncycastle.asn1.x509.AlgorithmIdentifier(
            org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.sha256WithRSAEncryption,
        )

        override fun getOutputStream(): java.io.OutputStream = java.io.OutputStream.nullOutputStream()

        // NOT ZEROES: a whole-file READ BINARY trims trailing zero octets, so a
        // signature of zeroes would come back shorter than it went in.
        override fun getSignature(): ByteArray = ByteArray(RSA_OCTETS) { (it + 1).toByte() }
    }
}
