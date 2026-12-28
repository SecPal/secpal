// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import org.gradle.jvm.application.tasks.CreateStartScripts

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

kotlin { jvmToolchain(21) }
application { mainClass = "io.secpal.work.VerifyAttestationKt" }

// Linux passes the whole shebang suffix as one argument. Keep Gradle's JAR order
// and put the main class before the script path the kernel appends.
val linuxLauncher = tasks.register("linuxLauncher") {
    val arguments = tasks.named<CreateStartScripts>("startScripts").map { scripts ->
        val classpath = requireNotNull(scripts.classpath).joinToString(":") { jar ->
            require(jar.name.matches(Regex("""[A-Za-z0-9_+.\-]+\.jar"""))) { "Unexpected verifier JAR: $jar" }
            "/verifier/lib/${jar.name}"
        }
        "-cp\n$classpath\n${scripts.mainClass.get()}\n"
    }
    val output = layout.buildDirectory.dir("linuxLauncher")
    inputs.property("arguments", arguments)
    outputs.dir(output)
    doLast {
        output.get().file("run").asFile.writeText("#!/java21/bin/java @/verifier/java.args\n")
        output.get().file("java.args").asFile.writeText(arguments.get())
    }
}

tasks.named<Sync>("installDist") {
    from(linuxLauncher) {
        include("run", "java.args")
        filePermissions { unix("0644") }
        filesMatching("run") { permissions { unix("0755") } }
    }
}
