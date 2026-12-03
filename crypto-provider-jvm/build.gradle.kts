plugins {
    id("e2ee.kmp-library")
    id("e2ee.maven-publish")
}

kotlin {
    sourceSets {
        jvmMain.dependencies {
            api(project(":crypto-core"))
            implementation(libs.bouncycastle.prov)
        }
        jvmTest.dependencies {
            implementation(project(":crypto-conformance"))
        }
    }
}
