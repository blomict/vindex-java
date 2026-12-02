pluginManagement {
    includeBuild("build-logic")
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        mavenCentral()
    }
}

rootProject.name = "vindex-java"

include("codec")
include("merkle")
include("note")
include("tiles")
include("client")
include("index")
include("auditor")
include("indexer")
include("cli")
