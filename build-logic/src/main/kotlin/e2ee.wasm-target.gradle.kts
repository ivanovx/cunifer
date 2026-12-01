import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl

plugins {
    id("org.jetbrains.kotlin.multiplatform")
}

// Kotlin/Wasm (wasmJs) таргет за браузърния клиент. Изключва се с -Pe2ee.wasm=false (напр. на CI без Node).
if (providers.gradleProperty("e2ee.wasm").orNull != "false") {
    kotlin {
        @OptIn(ExperimentalWasmDsl::class)
        wasmJs {
            // Тестовете вървят на Node (не изискват Chrome); браузърните тестове са изключени.
            nodejs()
            browser {
                testTask { enabled = false }
            }
        }
    }
}
