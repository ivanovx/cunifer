plugins {
    id("e2ee.kmp-library")
    alias(libs.plugins.sqldelight)
}

kotlin {
    // Генерираният от SQLDelight код няма изрични модификатори за видимост.
    explicitApiDisabled()

    sourceSets {
        commonMain.dependencies {
            api(project(":protocol-core"))
            implementation(libs.kotlinx.coroutines.core)
            implementation(libs.sqldelight.runtime)
        }
        // За Android/native добави съответните таргети и драйвери:
        // androidMain: app.cash.sqldelight:android-driver, nativeMain: app.cash.sqldelight:native-driver
        jvmMain.dependencies {
            implementation(libs.sqldelight.sqlite.driver)
        }
        commonTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}

sqldelight {
    databases {
        create("BlobDatabase") {
            packageName.set("dev.starken.e2ee.storage.sql")
        }
    }
}
