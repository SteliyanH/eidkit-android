plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.ktlint) apply false
}

// A single `analyze` entry point, so README.md's Gates section names one
// command and CI runs the same one. It is ktlint, not detekt, today.
tasks.register("analyze") {
    group = "verification"
    description = "Static analysis over every module."
    dependsOn(subprojects.map { "${it.path}:ktlintCheck" })
}
