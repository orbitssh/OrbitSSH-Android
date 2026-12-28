plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

val buildRustAndroid by tasks.registering(Exec::class) {
    group = "build"
    description = "Builds Rust orbitssh-core Android .so libraries and generates UniFFI Kotlin bindings"
    workingDir = rootProject.projectDir

    val abisProp = (project.findProperty("orbitssh.abis") as String?)
        ?: System.getenv("ORBITSSH_ABIS")
        ?: "arm64-v8a,armeabi-v7a,x86_64"

    inputs.file(rootProject.file("rust/Cargo.toml"))
    inputs.file(rootProject.file("rust/Cargo.lock"))
    inputs.file(rootProject.file("scripts/build-rust-android.sh"))
    inputs.dir(rootProject.file("rust/orbitssh-core/src"))
    inputs.file(rootProject.file("rust/orbitssh-core/Cargo.toml"))
    inputs.file(rootProject.file("rust/orbitssh-core/uniffi.toml"))
    inputs.dir(rootProject.file("rust/uniffi-bindgen/src"))
    inputs.file(rootProject.file("rust/uniffi-bindgen/Cargo.toml"))
    inputs.property("abis", abisProp)

    outputs.dir(layout.projectDirectory.dir("src/main/jniLibs"))
    outputs.dir(layout.projectDirectory.dir("src/main/java/uniffi"))

    commandLine("bash", "${rootProject.projectDir}/scripts/build-rust-android.sh", "--abis", abisProp)
}

android {
    namespace = "com.orbitssh.core.bridge"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets["main"].jniLibs.srcDirs("src/main/jniLibs")
    sourceSets["main"].java.srcDirs("src/main/java")
}

tasks.named("preBuild") {
    dependsOn(buildRustAndroid)
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    api(project(":core:model"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.android)
    implementation("${libs.jna.android.get()}@aar")
}
