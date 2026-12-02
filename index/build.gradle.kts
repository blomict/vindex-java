plugins { id("vindex.java-conventions") }

dependencies {
    api(project(":client"))
    implementation(project(":codec"))
}
