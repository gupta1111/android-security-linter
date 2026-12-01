// Gradle script plugin: adds a `securityScan` task that runs the Android Security Linter
// on the module and hooks it into `check`.
//
// Usage (in app/build.gradle.kts):
//     apply(from = rootProject.file("android-security-linter/gradle/asl-security.gradle.kts"))
//
// Optional properties (gradle.properties or -P on the command line):
//     asl.home    = folder that contains the `asl` Python package (default: parent of this script's folder)
//     asl.python  = python executable (default: python3)
//     asl.failOn  = none | info | low | medium | high | critical   (default: high)
//     asl.exclude = comma separated globs to skip, e.g. src/test/*,src/androidTest/*

val aslHome: String = (findProperty("asl.home") as String?)
    ?: (buildscript.sourceFile?.parentFile?.parentFile ?: rootDir).absolutePath
val aslPython: String = (findProperty("asl.python") as String?) ?: "python3"
val aslFailOn: String = (findProperty("asl.failOn") as String?) ?: "high"
val aslExcludes: List<String> = ((findProperty("asl.exclude") as String?) ?: "")
    .split(",").map { it.trim() }.filter { it.isNotEmpty() }

val securityScan = tasks.register<Exec>("securityScan") {
    group = "verification"
    description = "Runs Android Security Linter (manifest, network config, source and Gradle checks)."

    val reportDir = layout.buildDirectory.dir("reports/security").get().asFile
    workingDir = projectDir
    environment("PYTHONPATH", aslHome)

    val cmd = mutableListOf(
        aslPython, "-m", "asl", "scan", projectDir.absolutePath,
        "--format", "text,json,sarif,html",
        "--output-dir", reportDir.absolutePath,
        "--fail-on", aslFailOn,
        "--no-color",
    )
    aslExcludes.forEach { cmd += listOf("--exclude", it) }
    commandLine(cmd)

    doFirst { reportDir.mkdirs() }
}

// Android modules and plain Java modules both have a `check` lifecycle task.
tasks.matching { it.name == "check" }.configureEach { dependsOn(securityScan) }
