plugins {
    kotlin("jvm") version "1.9.24"
    `java-library`
}

// Lint version = Android Gradle Plugin version + 23.0.0  (AGP 8.5.2  ->  lint 31.5.2).
// Keep it aligned with the AGP version used by the app that consumes this module.
val lintVersion = "31.5.2"

repositories {
    google()
    mavenCentral()
}

dependencies {
    compileOnly("com.android.tools.lint:lint-api:$lintVersion")
    compileOnly("com.android.tools.lint:lint-checks:$lintVersion")

    testImplementation("com.android.tools.lint:lint-tests:$lintVersion")
    testImplementation("junit:junit:4.13.2")
}

// Lint discovers custom checks through this manifest entry.
tasks.jar {
    manifest {
        attributes("Lint-Registry-v2" to "com.asl.lint.SecurityIssueRegistry")
    }
}
