// Shared build rules for every vindex module. A module that applies this plugin gets:
// JDK 25, warnings as errors, Error Prone + NullAway, google-java-format, and JaCoCo
// coverage that fails the build below the configured minimum.
import net.ltgt.gradle.errorprone.CheckSeverity
import net.ltgt.gradle.errorprone.errorprone

plugins {
    `java-library`
    jacoco
    id("com.diffplug.spotless")
    id("net.ltgt.errorprone")
    id("info.solidsoft.pitest")
}

val libs = the<VersionCatalogsExtension>().named("libs")
fun lib(alias: String) = libs.findLibrary(alias).get()
fun version(alias: String) = libs.findVersion(alias).get().requiredVersion

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
}

dependencies {
    compileOnlyApi(lib("jspecify"))
    errorprone(lib("errorprone-core"))
    errorprone(lib("nullaway"))

    testImplementation(platform(lib("junit-bom")))
    testImplementation(lib("junit-jupiter"))
    testRuntimeOnly(lib("junit-platform-launcher"))
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 25
    options.encoding = "UTF-8"
    // Records the release version in module-info, where `glasshouse --version` reads it.
    options.javaModuleVersion = provider { project.version.toString() }
    // Every javac and Error Prone warning fails the build.
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
    // Error Prone needs JDK internals; forking lets the plugin pass the required flags.
    options.isFork = true
    options.errorprone {
        disableWarningsInGeneratedCode = true
        check("NullAway", CheckSeverity.ERROR)
        option("NullAway:OnlyNullMarked", "true")
        option("NullAway:JSpecifyMode", "true")
    }
}

// Reproducible archives: no timestamps, a fixed file order. Anyone who builds a release tag gets
// a distribution with the same SHA-256 as the published one.
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

spotless {
    java {
        target("src/**/*.java")
        googleJavaFormat(version("google-java-format"))
        trimTrailingWhitespace()
        endWithNewline()
    }
}

jacoco {
    toolVersion = version("jacoco")
}

tasks.test {
    useJUnitPlatform()
    finalizedBy(tasks.jacocoTestReport)
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required = true
        html.required = true
    }
}

tasks.jacocoTestCoverageVerification {
    dependsOn(tasks.test)
    violationRules {
        rule {
            limit {
                counter = "LINE"
                minimum = "0.95".toBigDecimal()
            }
            limit {
                counter = "BRANCH"
                minimum = "0.90".toBigDecimal()
            }
        }
    }
}

tasks.check {
    dependsOn(tasks.jacocoTestCoverageVerification)
}

// Mutation testing: `./gradlew pitest` makes small changes to the production code (flipped
// conditions, removed calls, altered return values) and reports every change that no test
// detects. Not part of `check`, because it runs the test suite once per mutant; CI runs it weekly.
pitest {
    pitestVersion = version("pitest")
    junit5PluginVersion = version("pitest-junit5")
    targetClasses = setOf("com.blomict.vindex.*")
    threads = Runtime.getRuntime().availableProcessors()
    outputFormats = setOf("HTML", "XML")
    timestampedReports = false
    exportLineCoverage = true
}
