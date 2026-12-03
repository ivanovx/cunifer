import org.gradle.api.publish.maven.MavenPublication

plugins {
    `maven-publish`
}

publishing {
    publications.withType<MavenPublication>().configureEach {
        when (name) {
            "jvm" -> artifactId = "${project.name.removeSuffix("-jvm")}-jvm"
            "kotlinMultiplatform" ->
                if (project.name.endsWith("-jvm")) artifactId = "${project.name}-multiplatform"
        }

        pom {
            name.set("starken-e2ee ${project.name}")
            description.set("Kotlin/JVM library module from starken-e2ee.")
            url.set("https://github.com/ivanovx/cunifer")
            licenses {
                license {
                    name.set("Apache License, Version 2.0")
                    url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    distribution.set("repo")
                }
            }
        }
    }
}
