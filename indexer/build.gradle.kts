plugins { id("vindex.java-conventions") }

dependencies {
    api(project(":auditor"))
}

sourceSets {
    test {
        // The honest index and the reference responses written by tools/auditgen.
        resources.srcDir("../auditor/src/test/resources")
    }
}
