plugins {
    id("org.springframework.boot") version "3.5.0"
    id("org.openapi.generator") version "7.12.0"
}
dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-data-jpa")
}
openApiGenerate {
    generatorName.set("spring")
    inputSpec.set("$rootDir/specs/api.yml")
    apiPackage.set("com.example.demo.api")
    configOptions.set(mapOf("interfaceOnly" to "true", "useTags" to "true"))
}
