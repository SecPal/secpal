// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

plugins {
    kotlin("jvm")
    application
}

repositories {
    google()
    mavenCentral()
}

val secpalVerifierBouncyCastleVersion: String by project
val secpalVerifierGuavaVersion: String by project

dependencies {
    implementation("com.android.keyattestation:keyattestation:0.4")
    implementation("com.google.code.gson:gson:2.15.0")
    testImplementation(kotlin("test-junit"))
    constraints {
        implementation("org.bouncycastle:bcpkix-jdk18on") {
            version { strictly(secpalVerifierBouncyCastleVersion) }
            because("Use the patched Bouncy Castle family for attestation certificate processing.")
        }
        implementation("com.google.guava:guava") {
            version { strictly(secpalVerifierGuavaVersion) }
            because("Use the patched JRE release for CVE-2026-102554.")
        }
    }
}

val nfc64 = providers.gradleProperty("secpalNfc64").orNull == "true"
kotlin {
    jvmToolchain(21)
    sourceSets.main { kotlin.srcDir(if (nfc64) "src/nfc64" else "src/standard") }
}
tasks.test { systemProperty("nfc64", nfc64) }
application { mainClass = "io.secpal.work.VerifyAttestationKt" }
