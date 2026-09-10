plugins {
    alias(libs.plugins.android.library)
    `maven-publish`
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

// ── Publication ─────────────────────────────────────────────────────────────
//
// The `android { publishing { singleVariant("release") } }` block above is
// VARIANT configuration: it makes AGP assemble a "release" software component
// with a sources jar. It creates no publication — without the block below,
// `publish` has nothing to do and the library is not consumable. Coordinates
// come from the root gradle.properties, the single source of truth shared
// with eidkit-core; the two artefacts version together because this POM names
// that one at exactly this version.
group = providers.gradleProperty("EIDKIT_GROUP").get()
version = providers.gradleProperty("EIDKIT_VERSION").get()

publishing {
    publications {
        // INSIDE afterEvaluate BECAUSE AGP CREATES THE COMPONENT LATE. The
        // "release" software component does not exist until AGP has finished
        // configuring the variants; referencing it eagerly is an unresolved
        // component, not an error message that names the cause.
        afterEvaluate {
            create<MavenPublication>("release") {
                from(components["release"])
                pom {
                    name.set("eidkit-android")
                    description.set(
                        "Android platform surface for eidkit-core: NFC IsoDep and USB CCID " +
                            "transports behind testable seams. The host owns the reader session " +
                            "and supplies the card profile.",
                    )
                    url.set("https://github.com/SteliyanH/eidkit-android")
                    licenses {
                        license {
                            name.set("MIT License")
                            url.set("https://opensource.org/licenses/MIT")
                        }
                    }
                    developers {
                        developer {
                            id.set("SteliyanH")
                            name.set("Steliyan Hadzhidenev")
                        }
                    }
                    scm {
                        url.set("https://github.com/SteliyanH/eidkit-android")
                        connection.set("scm:git:https://github.com/SteliyanH/eidkit-android.git")
                        developerConnection.set("scm:git:ssh://git@github.com/SteliyanH/eidkit-android.git")
                    }
                }
            }
        }
    }
    repositories {
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/SteliyanH/eidkit-android")
            // Same rule as eidkit-core: environment or an uncommitted
            // properties file, never this tree.
            credentials {
                username = providers.gradleProperty("gpr.user").orNull ?: System.getenv("GITHUB_ACTOR")
                password = providers.gradleProperty("gpr.key").orNull ?: System.getenv("GITHUB_TOKEN")
            }
        }
    }
}
