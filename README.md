# Componente de Certificación Electrónica SEP (DEC v3.0) — Iteración 1 (`TS-11`)

Proyecto recepcional de la Licenciatura en Ingeniería en Sistemas y Tecnologías de la Información (LISTI) — Universidad Veracruzana (FEI).

- **Autor:** Pablo Arnaud Cruz
- **Director de Tesis:** Dr. Juan Manuel Gutiérrez Méndez
- **Stack:** Java 17 LTS + Spring Boot 3.3.5 + Maven + JAXP (Anti-XXE) + JUnit 5

## ¿Qué incluye esta Iteración 1?
1. Estructura base Maven lista para ejecutarse sin depender todavía de una base de datos externa.
2. Esquema oficial `IPESCertificado1_0.xsd` v3.0 saneado y cargado localmente (`ADR-03` / `BR-05`).
3. Endpoint `POST /api/v1/sep/dec/autenticacion-fea` con:
   - Validación de tamaño máximo (5 MB) y huella de integridad `sha256Xml`.
   - Defensa anti-XXE bloqueando `<!DOCTYPE>` y `<!ENTITY>` (`BR-04`).
   - Prohibición del carácter `|` y espacios laterales.
   - Validación cruzada de identidad IPES / RVOE / Certificado (`BR-03`).
   - Regla aritmética 6.1.9 de la SEP (exclusión de materias Complementarias `266` en créditos y promedio).
   - Manejo seguro de errores sin *stack traces* (`OWASP ASVS V7.4`) y `X-Trace-Id`.
4. Script DDL de PostgreSQL 16 (`V1__init_componente_sep_dec_v3.sql`) listo en `src/main/resources/db/migration/`.
5. Colección de Postman lista en `postman/Componente_SEP_DEC_v3_Iteracion1.postman_collection.json`.

## Comandos rápidos
```bash
# 1. Correr todas las pruebas automatizadas (JUnit 5)
mvn test

# 2. Encender el servidor en el puerto 8080
mvn spring-boot:run
```
Una vez encendido, puedes abrir Swagger en: `http://localhost:8080/swagger-ui.html`
