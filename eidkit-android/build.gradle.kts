plugins {
    alias(libs.plugins.android.library)
    // NO `org.jetbrains.kotlin.android` PLUGIN. AGP 9 has Kotlin support built
    // in and refuses to apply it. The `kotlin { }` block below is AGP's own.
    alias(libs.plugins.ktlint)
}

android {
    namespace = "io.github.eidkit.android"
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
}
