plugins {
    id("e2ee.kmp-library")
    id("e2ee.maven-publish")
    id("e2ee.wasm-target")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":crypto-core"))
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
        jvmTest.dependencies {
            implementation(project(":crypto-provider-jvm"))
            implementation(libs.jazzer.junit)
        }
    }
}

// Общите тестове на engine-а се изпълняват и на Wasm (Node) с libsodium провайдъра.
if (providers.gradleProperty("e2ee.wasm").orNull != "false") {
    kotlin {
        sourceSets {
            wasmJsTest.dependencies {
                implementation(project(":crypto-provider-wasm"))
            }
        }
    }
}
