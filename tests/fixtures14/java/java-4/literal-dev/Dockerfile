FROM eclipse-temurin:21
COPY target/demo.jar /app.jar
ENTRYPOINT ["java","-Dspring.profiles.active=prod","-jar","/app.jar"]
