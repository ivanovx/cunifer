plugins {
    id("e2ee.kmp-library")
    id("e2ee.wasm-target")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":crypto-core"))
            // Проверките ползват kotlin.test; провайдърите ги викат от собствените си тестове.
            api(kotlin("test"))
        }
    }
}
