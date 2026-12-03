plugins {
    id("e2ee.kmp-library")
    id("e2ee.wasm-target")
}

kotlin {
    sourceSets {
        wasmJsMain.dependencies {
            api(project(":crypto-core"))
            implementation(libs.kotlinx.coroutines.core)
            // libsodium, компилиран до WebAssembly; след `await ready` всички функции са синхронни.
            implementation(npm("libsodium-wrappers-sumo", libs.versions.libsodium.get()))
            implementation(npm("@noble/post-quantum", libs.versions.noble.post.quantum.get()))
        }
        wasmJsTest.dependencies {
            implementation(project(":crypto-conformance"))
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}
