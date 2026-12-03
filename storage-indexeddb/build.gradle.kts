plugins {
    id("e2ee.kmp-library")
    id("e2ee.wasm-target")
}

kotlin {
    sourceSets {
        wasmJsMain.dependencies {
            api(project(":protocol-core"))
            implementation(libs.kotlinx.coroutines.core)
        }
        wasmJsTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}
