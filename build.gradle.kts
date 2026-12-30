plugins {
    `java-library`
    `maven-publish`
    signing
}

group = "app.useinline"
version = "0.3.0"

java {
    withSourcesJar()
    withJavadocJar()
}
tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:all,-options")
}
tasks.compileJava { options.release = 11 }
tasks.javadoc {
    options.encoding = "UTF-8"
    (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:all", true)
}
tasks.jar { manifest { attributes("Automatic-Module-Name" to "app.useinline.guard") } }

// The library itself needs nothing but Java. The web server brings one of these two along.
dependencies {
    compileOnly("jakarta.servlet:jakarta.servlet-api:5.0.0")
    compileOnly("javax.servlet:javax.servlet-api:4.0.1")
}

// For Maven Central: ./gradlew bundleForMavenCentral, with SIGNING_KEY and SIGNING_PASSWORD set, makes the file to upload.
val release = layout.buildDirectory.dir("release")
publishing {
    repositories { maven { name = "release"; url = uri(release) } }
    publications.register<MavenPublication>("release") {
        artifactId = "inline-guard"
        from(components["java"])
        pom {
            name = "Inline Guard"
            description = "Keeps an Inline waiting room in front of the pages and APIs of a Java server."
            url = "https://useinline.app/docs/snippets"
            licenses { license { name = "MIT License"; url = "https://opensource.org/license/mit" } }
            developers { developer { name = "Inline"; email = "contact@useinline.app"; organization = "Inline"; organizationUrl = "https://useinline.app" } }
            scm { url = "https://github.com/useinline-app/inline-java"; connection = "scm:git:https://github.com/useinline-app/inline-java.git" }
        }
    }
}
signing {
    val key = providers.environmentVariable("SIGNING_KEY").orNull
    isRequired = key != null
    if (key != null) {
        useInMemoryPgpKeys(key, providers.environmentVariable("SIGNING_PASSWORD").orNull)
        sign(publishing.publications)
    }
}
tasks.register<Zip>("bundleForMavenCentral") {
    dependsOn("publishReleasePublicationToReleaseRepository")
    from(release) { exclude("**/maven-metadata.xml*") }
    archiveFileName = "inline-guard-$version.zip"
    destinationDirectory = layout.buildDirectory
}
