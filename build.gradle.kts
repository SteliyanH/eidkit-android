plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.ktlint) apply false
}

// A single `analyze` entry point, so war-council.yaml names one command and CI
// runs the same one. See the gate note in war-council.yaml for why this is
// ktlint and not detekt today.
tasks.register("analyze") {
    group = "verification"
    description = "Static analysis over every module."
    dependsOn(subprojects.map { "${it.path}:ktlintCheck" })
}
