/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import io.github.steliyanh.eidkit.transport.wrappers.SecureMessagingWrapper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.lang.reflect.Modifier
import java.util.jar.JarFile

/**
 * THE COUNT, SO DRIFT IS VISIBLE — and it is THREE in this repository.
 *
 * docs/API-NAMES.md §1.1 keeps a count of the types that carry a thread-safety
 * assertion no compiler can check, for one reason: **so that a further one is a
 * review question rather than a detail.** A count that is only written in prose
 * is a count that goes stale the first time somebody is in a hurry, and this
 * suite is what stops that.
 *
 * The three, and the count moved from two to three on 2026-09-07 by review, not
 * by accretion:
 *
 *  1. [NFCCardTransport] — `IsoDep` has no thread-safety documentation;
 *  2. [SecureMessagingWrapper] — it guards a `SecureMessaging` that deliberately
 *     does not claim shareability;
 *  3. [UsbCCIDBulkLink] — `UsbDeviceConnection` has no thread-safety
 *     documentation either. RAISED on that class as a review question rather
 *     than added unilaterally, and then approved for the same reason the other
 *     two rest on.
 *
 * The iOS twin ships TWO. It has no CCID transport to carry a third, so the
 * count is per repository and both manifests state both numbers.
 *
 * ## WHAT THIS SUITE CAN AND CANNOT PROVE, said plainly
 *
 * Kotlin has no `@unchecked Sendable` and therefore no mark a test can count.
 * **Nothing here proves the assertions are TRUE** — only review does, which is
 * the weakness §1.1 already records. What is mechanically checkable is:
 *
 *  * the FIELD SHAPE each argument claims, so a `var` added later cannot make an
 *    argument silently false; and
 *  * that no OTHER class in this module has acquired a platform handle, which is
 *    the route by which a FOURTH assertion would arrive. That is a proxy and is
 *    described as one.
 */
class ThreadSafetyAssertionCountTest {

    /**
     * Claim 1 of the third assertion: `UsbCCIDBulkLink` holds THREE `val`s and
     * nothing else.
     *
     * The whole argument for asserting over a `UsbDeviceConnection` is that the
     * seam confines it to twenty lines. A fourth field, or a mutable one, is a
     * different class from the one that was reviewed.
     */
    @Test
    fun theUsbSeamHoldsThreeValsAndNothingElse() {
        val fields = UsbCCIDBulkLink::class.java.declaredFields
            .filterNot { it.isSynthetic }
            .filterNot { Modifier.isStatic(it.modifiers) }
        assertEquals("UsbCCIDBulkLink's field list is part of assertion 3's argument: $fields", 3, fields.size)
        val mutable = fields.filterNot { Modifier.isFinal(it.modifiers) }
        assertTrue("UsbCCIDBulkLink grew a mutable field: $mutable", mutable.isEmpty())
    }

    /**
     * `CCIDCardTransport` carries NO assertion, and the reason is a fact about
     * its fields rather than a promise: it holds no platform handle at all.
     *
     * If it ever holds one, the third assertion stops being twenty lines and the
     * review that approved it no longer covers what is there.
     */
    @Test
    fun theCcidTransportHoldsNoPlatformHandle() {
        val platform = CCIDCardTransport::class.java.declaredFields
            .filterNot { it.isSynthetic }
            .filterNot { Modifier.isStatic(it.modifiers) }
            .filter { it.type.name.startsWith("android.") }
        assertTrue(
            "CCIDCardTransport acquired a platform handle and would now carry an assertion: $platform",
            platform.isEmpty(),
        )
    }

    /**
     * THE DRIFT DETECTOR, AND IT IS A PROXY.
     *
     * A fourth assertion would arrive the way the third did: a class in this
     * module starts holding a platform type whose thread safety the platform does
     * not document. Exactly two classes in `eidkit-android` hold one, and both
     * are seam adapters that exist for that purpose. A third name appearing in
     * this set is the review question §1.1 describes, and failing here is how it
     * gets asked.
     *
     * It is a PROXY, not a proof: a class could carry an assertion without
     * holding an `android.*` field, as `SecureMessagingWrapper` does in
     * `eidkit-core`. Those are named in the KDoc above and counted by review.
     */
    @Test
    fun onlyTheTwoSeamAdaptersHoldAPlatformHandle() {
        val holders = classesInThisModule()
            .filter { type ->
                type.declaredFields
                    .filterNot { it.isSynthetic }
                    .filterNot { Modifier.isStatic(it.modifiers) }
                    .any { it.type.name.startsWith("android.") }
            }
            .map { it.simpleName }
            .toSortedSet()
        assertEquals(
            "the set of classes holding a platform handle changed; §1.1 says that is a review question",
            sortedSetOf("IsoDepNFCLink", "UsbCCIDBulkLink"),
            holders,
        )
    }

    /**
     * The two carriers that live outside this module are still reachable, so the
     * count is a list and not a number nobody can follow.
     *
     * EVERY MUTABLE FIELD IS NAMED HERE, AND THAT IS THE POINT. The exemption
     * list is not "fields we decided to ignore"; it is the exact set each type's
     * §1.1 argument claims to guard, so a `var` added later — by anyone, for any
     * reason — fails this test and has to be argued for. `isExchanging` joined
     * the list when the audits found that both types' third claim rested on
     * `DirectCardConnection` refusing overlap, which is a property of a
     * COLLABORATOR a host is free not to use. Each type now refuses overlap
     * itself, and this is the flag that does it.
     */
    @Test
    fun theOtherTwoCarriersAreTheOnesTheManifestNames() {
        val guarded = mapOf(
            // Both are read and written only under the type's own lock.
            NFCCardTransport::class.java to setOf("isExchanging"),
            SecureMessagingWrapper::class.java to setOf("secureMessaging", "isExchanging"),
        )
        for ((carrier, allowed) in guarded) {
            val mutable = carrier.declaredFields
                .filterNot { it.isSynthetic }
                .filterNot { Modifier.isStatic(it.modifiers) }
                .filterNot { Modifier.isFinal(it.modifiers) }
                .map { it.name }
                .filterNot { it in allowed }
            assertTrue("${carrier.simpleName} grew an unguarded mutable field: $mutable", mutable.isEmpty())
            // And the guard is real: a lock, and a final one, or the exemption
            // above is a word rather than a mechanism.
            val locks = carrier.declaredFields
                .filter { java.util.concurrent.locks.Lock::class.java.isAssignableFrom(it.type) }
            assertTrue("${carrier.simpleName} exempts a field but holds no lock", locks.isNotEmpty())
            assertTrue(
                "${carrier.simpleName}'s lock must itself be final",
                locks.all { Modifier.isFinal(it.modifiers) },
            )
        }
    }

    /**
     * Loads every class this module compiled, from wherever the build put them.
     *
     * Enumerating a package is not something the JVM offers, so the code source
     * location is read instead — and AGP gives that as a DIRECTORY under some
     * task graphs and as a JAR under others, so both are handled. **It FAILS
     * CLOSED**: an empty result is an assertion failure, never a silently
     * passing test that examined nothing, which is the shape of guard this
     * project has been caught by before.
     */
    private fun classesInThisModule(): List<Class<*>> {
        val domain = requireNotNull(UsbCCIDBulkLink::class.java.protectionDomain) {
            "no protection domain: this test cannot find the compiled classes to read"
        }
        val source = requireNotNull(domain.codeSource) { "no code source to read" }
        val root = File(source.location.toURI())
        val names = when {
            root.isDirectory -> root.walkTopDown()
                .filter { it.isFile && it.extension == "class" }
                .map { it.relativeTo(root).path.removeSuffix(".class").replace(File.separatorChar, '.') }
                .toList()
            root.isFile -> JarFile(root).use { jar ->
                jar.entries().toList()
                    .map { it.name }
                    .filter { it.endsWith(".class") }
                    .map { it.removeSuffix(".class").replace('/', '.') }
            }
            else -> throw AssertionError("the compiled classes are neither a directory nor a jar: $root")
        }.filter { it.startsWith(PACKAGE) }
        assertTrue("no compiled classes were found in $root; this test examined nothing", names.isNotEmpty())
        return names.mapNotNull { runCatching { Class.forName(it, false, javaClass.classLoader) }.getOrNull() }
    }

    private companion object {
        const val PACKAGE = "io.github.steliyanh.eidkit.android."
    }
}
