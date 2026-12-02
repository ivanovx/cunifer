pluginManagement {
    includeBuild("build-logic")
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    // PREFER_PROJECT, а не FAIL_ON_PROJECT_REPOS: Kotlin/Wasm добавя в КОРЕНА свой репозиторий за изтегляне на Node.js
    // (https://nodejs.org/dist). Модулите без собствени репозитории ползват тези от settings.
    repositoriesMode.set(RepositoriesMode.PREFER_PROJECT)
    repositories {
        mavenCentral()
    }
}

rootProject.name = "starken-e2ee"

include(":crypto-core")
include(":crypto-provider-jvm")
include(":protocol-core")
include(":storage-sqldelight")
include(":crypto-conformance")
include(":backend-java")

// Модулите само за браузър (Kotlin/Wasm). Изключват се с -Pe2ee.wasm=false.
if (providers.gradleProperty("e2ee.wasm").orNull != "false") {
    include(":crypto-provider-wasm")
    include(":storage-indexeddb")
}
