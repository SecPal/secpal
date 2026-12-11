// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

pluginManagement {
    val secpalVerifierKotlinVersion: String by settings
    plugins {
        id("org.jetbrains.kotlin.jvm") version secpalVerifierKotlinVersion
    }
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

rootProject.name = "secpal-verify-android-attestation"

val upstream = providers.gradleProperty("keyAttestationSource").orNull
    ?: error("Supply the pinned Android Key Attestation Verifier checkout with -PkeyAttestationSource")
includeBuild(upstream) {
    dependencySubstitution {
        substitute(module("com.android.keyattestation:keyattestation")).using(project(":"))
    }
}
