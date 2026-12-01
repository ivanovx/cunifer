plugins {
    id("e2ee.kmp-library")
}

kotlin {
    sourceSets {
        jvmMain.dependencies {
            api(project(":crypto-core"))
        }
        jvmTest.dependencies {
            implementation(project(":crypto-conformance"))
        }
    }
}
