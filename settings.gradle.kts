pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "eidkit-android"

// TWO MODULES, AND THE SPLIT IS THE ARCHITECTURAL DECISION OF THIS PASS.
//
//   eidkit-core     pure Kotlin/JVM. Every layer that can be verified without a
//                   device: transport contract and decorator chain, card
//                   session, card profile, protocol engines, operations. Runs
//                   under `./gradlew test` on a plain JVM, with no emulator and
//                   no card.
//   eidkit-android  Android library. ONLY the platform handles: IsoDep, USB
//                   CCID, and loading a profile from APK assets.
//
// The reasoning is docs/API-NAMES.md §2.1, restated: a component the platform
// makes untestable does not belong in a library whose whole claim is that it is
// verified. It cannot be deleted here — NFC and CCID are the point — so it is
// ISOLATED instead, in a module small enough to read in one sitting.
include(":eidkit-core")
include(":eidkit-android")
