plugins {
    id("vindex.java-conventions")
    application
}

dependencies {
    implementation(project(":auditor"))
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
