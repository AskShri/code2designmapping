import org.openapitools.generator.gradle.plugin.tasks.GenerateTask
plugins {
    id("org.springframework.boot") version "3.5.0"
    id("org.openapi.generator") version "7.12.0"
}
dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-data-jpa")
}
tasks.register<GenerateTask>(
    "generatePets"
) {
    generatorName.set("spring")
    inputSpec.set("$projectDir/src/main/resources/pets.yml")
    apiPackage.set("com.example.demo.api")
    configOptions.set(mapOf("interfaceOnly" to "true", "useTags" to "true"))
}
tasks.register("generateOwners", GenerateTask::class) {
    generatorName.set("spring")
    inputSpec.set("$projectDir/src/main/resources/owners.yml")
    apiPackage.set("com.example.demo.api")
    configOptions.set(mapOf("interfaceOnly" to "true", "useTags" to "true"))
}
