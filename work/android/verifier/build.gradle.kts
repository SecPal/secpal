// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

plugins {
    kotlin("jvm") version "2.5.0"
    application
}

repositories {
    google()
    mavenCentral()
}

dependencies {
    implementation("com.android.keyattestation:keyattestation:0.4")
    implementation("com.google.code.gson:gson:2.15.0")
    testImplementation(kotlin("test-junit"))
    constraints {
        implementation("org.bouncycastle:bcpkix-jdk18on") {
            version { strictly("1.87") }
            because("Use the patched Bouncy Castle family for attestation certificate processing.")
        }
        implementation("com.google.guava:guava") {
            version { strictly("33.7.2-jre") }
            because("Use the patched JRE release for CVE-2026-102554.")
        }
    }
}

kotlin { jvmToolchain(21) }
application { mainClass = "io.secpal.work.VerifyAttestationKt" }
