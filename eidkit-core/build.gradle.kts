plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.ktlint)
}

// THE SPECIFICATION CORPUS IS A SHARED ARTEFACT, AND IT LIVES AT THE REPOSITORY
// ROOT FOR THE SAME REASON `Schema/` DOES.
//
// `Fixtures/spec-known-answer-vectors.json` is byte-identical to the eidkit-ios
// copy at Tests/EIDKitTests/Fixtures/, and `SpecVectorCorpusTest` pins its
// SHA-256. It is not stored under `eidkit-core/src/`, and that placement is a
// decision rather than an accident: the constants gate's `unexplainedByteRun`
// rule is scoped to `eidkit-(core|android)/src/`, and a file that is nothing but
// published known-answer vectors produces 668 findings there — every one of them
// a document edition year or an RFC 4493 test vector, none of them a card
// constant. The control that replaces the scan is the STRONGER one the rules
// file already names for the schema: a digest cannot be argued with.
//
// Adding it as a test resource root is what makes it loadable from the classpath
// without a second copy. It is test-only and never reaches the published
// artifact.
sourceSets {
    test {
        resources.srcDir(rootProject.layout.projectDirectory.dir("Fixtures"))
    }
}

kotlin {
    jvmToolchain(17)

    // EXPLICIT API MODE IS A GATE, NOT A STYLE SETTING.
    //
    // Swift makes a declaration internal unless it says `public`; Kotlin makes
    // it public unless it says otherwise. Without this, the surface docs/API-NAMES.md
    // is a contract over would grow by accident — a helper written for one call
    // site would be public, mirrored on iOS by nobody, and part of the ABI
    // forever. Explicit mode also forces an explicit return type on every public
    // declaration, so a signature cannot change because an implementation
    // changed shape.
    explicitApi()

    compilerOptions {
        // The static-analysis gate cannot see a Kotlin compiler warning, and a
        // warning nobody fails on is a warning nobody reads. iOS learned this
        // with OpenSSL deprecations that only surfaced on a full rebuild.
        allWarningsAsErrors.set(true)
        // Default interface methods, so `CardTransportWrapper.capabilities` is a real
        // default rather than a synthetic bridge a Java consumer has to reimplement.
        jvmDefault.set(org.jetbrains.kotlin.gradle.dsl.JvmDefaultMode.NO_COMPATIBILITY)
    }
}

dependencies {
    api(libs.kotlinx.coroutines.core)

    // BouncyCastle is an `implementation` dependency ON PURPOSE. No BouncyCastle
    // type appears in any signature in docs/API-NAMES.md, and none may: the
    // shared surface must be describable in the same words on both platforms,
    // and iOS cannot name an org.bouncycastle type. The provider is an
    // implementation detail of the protocol engines.
    implementation(libs.bouncycastle.prov)
    implementation(libs.bouncycastle.pkix)

    testImplementation(libs.junit)
    // Test-only. MirroredNamesTest enumerates sealed subtypes to pin the contract;
    // reflection never enters the shipped artifact.
    testImplementation(kotlin("reflect"))
    testImplementation(libs.kotlinx.coroutines.test)
}

tasks.withType<Test>().configureEach {
    useJUnit()
    testLogging {
        events("passed", "skipped", "failed")
    }
}
