plugins {
    id("e2ee.kmp-library")
    id("e2ee.maven-publish")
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
