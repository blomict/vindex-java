plugins {
    id("vindex.java-conventions")
    application
}

dependencies {
    implementation(project(":indexer"))
}

application {
    applicationName = "glasshouse"
    mainModule = "com.blomict.vindex.cli"
    mainClass = "com.blomict.vindex.cli.Glasshouse"
}

sourceSets {
    test {
        // Reuse the snapshot of the live Android log instead of committing a second copy.
        resources.srcDir("../client/src/test/resources")
        // ...and the responses verified by the Go reference index client.
        resources.srcDir("../index/src/test/resources")
        // ...and the honest and false indexes written by tools/auditgen.
        resources.srcDir("../auditor/src/test/resources")
    }
}

// Not mutation tested: the command line is thin glue over the library modules, and its tests
// start real HTTP servers, which makes PIT spend seconds on every mutant. Its behaviour is covered
// by end-to-end tests; the library modules it calls are mutation tested.
tasks.named("pitest") {
    enabled = false
}
