plugins {
    alias(libs.plugins.android.library)
    // NO `org.jetbrains.kotlin.android` PLUGIN. AGP 9 has Kotlin support built
    // in and refuses to apply it. The `kotlin { }` block below is AGP's own.
    alias(libs.plugins.ktlint)
}

android {
    namespace = "io.github.steliyanh.eidkit.android"
    compileSdk = libs.versions.compileSdk.get().toInt()

    defaultConfig {
        minSdk = libs.versions.minSdk.get().toInt()
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        targetSdk = libs.versions.targetSdk.get().toInt()
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

kotlin {
    jvmToolchain(17)
    explicitApi()
    compilerOptions {
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    api(project(":eidkit-core"))

    // THIS MODULE HAS JVM UNIT TESTS, AND THAT IS THE POINT OF THE SEAMS.
    //
    // war-council.yaml says this module holds ONLY the platform handles, and it
    // still does: `IsoDepNFCLink` and `UsbCCIDBulkLink` are the platform, and
    // between them they are under a hundred lines of forwarding. What sits ABOVE
    // them — capability derivation, length guards, CCID frame assembly and
    // parsing, sequence numbering, chaining, status interpretation and every
    // error mapping — is pure byte work, and pure byte work that nothing
    // executes is exactly the shape the iOS reader session failed in.
    //
    // These tests need no emulator, no device, no card and no `android.*` class:
    // they drive `NFCLink` and `CCIDBulkLink` fakes, and they run under
    // `testDebugUnitTest`, which `./gradlew test` — the gate named in
    // war-council.yaml — already invokes. No gate is weakened and none is added.
    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}
