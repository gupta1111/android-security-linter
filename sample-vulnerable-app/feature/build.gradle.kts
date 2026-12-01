// INTENTIONALLY INSECURE demo build script (Kotlin DSL flavour).
plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.vulnbank.feature"
    compileSdk = 34

    defaultConfig {
        minSdk = 21
        targetSdk = 33
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
}
