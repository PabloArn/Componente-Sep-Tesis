# Aquí compilo mi proyecto Java 17 con Maven en una etapa limpia
FROM maven:3.9.9-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mvn clean package -DskipTests

# Aquí corro el archivo generado usando un usuario sin permisos de administrador (OWASP ASVS V14.4)
FROM eclipse-temurin:17-jre-alpine
RUN addgroup -S sepgrp && adduser -S sepuser -G sepgrp
WORKDIR /app
COPY --from=build /app/target/componente-sep-dec-v3-1.0.0-ITERACION1.jar app.jar
USER sepuser
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
