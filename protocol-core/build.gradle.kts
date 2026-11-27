plugins {
    id("e2ee.kmp-library")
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
        }
    }
}
