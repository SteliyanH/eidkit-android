plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.ktlint)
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
