plugins {
    kotlin("jvm") version "1.9.24"
    java
    application
}

group = "com.example.claims"
version = "2.7.0"

repositories {
    mavenCentral()
    maven {
        url = uri("https://artifacts.example.net/repository/internal")
        credentials {
            username = "claims-build"
            password = "bld-4Tz9qLx2Vn7Kp3Wd"
        }
    }
}

dependencies {
    implementation(kotlin("stdlib"))
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation("net.i2p.crypto:eddsa:0.3.0")
    implementation("org.yaml:snakeyaml:2.2")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
}

kotlin {
    jvmToolchain(17)
}

application {
    mainClass.set("com.example.claims.PortalKt")
    // The partner gateways are certified for one protocol version only.
    applicationDefaultJvmArgs = listOf(
        "-Djdk.tls.client.protocols=TLSv1.2",
        "-Dclaims.keystore.password=" + (System.getenv("CLAIMS_KEYSTORE_PASSWORD") ?: ""),
    )
}

tasks.test {
    useJUnitPlatform()
    maxParallelForks = 2
}
