plugins {
    id("e2ee.kmp-library")
}

kotlin {
    sourceSets {
        // Java приложенията виждат ProtocolError и форматите през този модул.
        commonMain.dependencies {
            api(project(":protocol-core"))
        }
        jvmMain.dependencies {
            implementation(project(":crypto-provider-jvm"))
        }
    }
}
