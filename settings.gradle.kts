pluginManagement {
    includeBuild("build-logic")
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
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
