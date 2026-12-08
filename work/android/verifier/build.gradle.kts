// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

plugins {
    kotlin("jvm") version "2.2.0"
    application
}

repositories {
    google()
    mavenCentral()
}

dependencies {
    implementation("com.android.keyattestation:keyattestation:0.4")
    implementation("com.google.code.gson:gson:2.14.0")
    testImplementation(kotlin("test-junit"))
}

kotlin { jvmToolchain(21) }
application { mainClass = "io.secpal.work.VerifyAttestationKt" }
