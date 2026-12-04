import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("org.jetbrains.kotlin.multiplatform")
}

val catalog = extensions.getByType<VersionCatalogsExtension>().named("libs")

kotlin {
    // Публичният API е контракт на библиотеката: всичко публично е изрично.
    // Изключение: модули с генериран код (SQLDelight) — той няма изрични модификатори за видимост.
    if (project.name !in setOf("storage-sqldelight")) {
        explicitApi()
    }

    // Native таргети (linuxX64, macosArm64, iosArm64, androidTarget ...) се добавят тук,
    // когато има съответен CryptoSuite провайдер за тях (виж README, Milestone 3).
    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_25)
        }
    }

    compilerOptions {
        allWarningsAsErrors.set(
            providers.gradleProperty("e2ee.werror").map(String::toBoolean).orElse(false),
        )
    }

    sourceSets {
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
        jvmTest.dependencies {
            implementation(project.dependencies.platform(catalog.findLibrary("junit-bom").get()))
            runtimeOnly(catalog.findLibrary("junit-platform-launcher").get())
        }
    }
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}
