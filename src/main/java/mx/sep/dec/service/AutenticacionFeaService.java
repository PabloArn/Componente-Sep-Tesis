package mx.sep.dec.service;

import mx.sep.dec.config.SchemaPathProperties;
import mx.sep.dec.dto.AutenticacionFeaRequest;
import mx.sep.dec.dto.AutenticacionFeaResponse;
import mx.sep.dec.exception.SepDomainException;
import mx.sep.dec.repository.PadronCatalogosRepository;
import mx.sep.dec.validator.ReglasNegocioDecValidator;
import mx.sep.dec.validator.XmlXsdValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

/**
 * Aquí coordino todo el flujo de la Iteración 1 para recibir y validar un XML DEC v3.0
 * antes de pasar a las siguientes fases de firma con el Bus Criptográfico y timbrado.
 */
@Service
public class AutenticacionFeaService {

    private static final Logger log = LoggerFactory.getLogger(AutenticacionFeaService.class);

    private final SchemaPathProperties properties;
    private final PadronCatalogosRepository repository;
    private final XmlXsdValidator xmlXsdValidator;
    private final ReglasNegocioDecValidator reglasNegocioValidator;

    public AutenticacionFeaService(SchemaPathProperties properties,
                                   PadronCatalogosRepository repository,
                                   XmlXsdValidator xmlXsdValidator,
                                   ReglasNegocioDecValidator reglasNegocioValidator) {
        this.properties = properties;
        this.repository = repository;
        this.xmlXsdValidator = xmlXsdValidator;
        this.reglasNegocioValidator = reglasNegocioValidator;
    }

    public AutenticacionFeaResponse procesarFase1(AutenticacionFeaRequest request,
                                                  String apiKeyHeader,
                                                  String ipesHeader,
                                                  String traceId) {

        // Paso 1: Aquí reviso que la petición traiga la llave de acceso y el encabezado de la escuela
        if (apiKeyHeader == null || !properties.getApiKeyPruebas().equals(apiKeyHeader)) {
            throw new SepDomainException(101, HttpStatus.UNAUTHORIZED, "AUTENTICACION_CANAL",
                    "Falta la llave de autenticación X-API-Key o no es válida.");
        }

        if (ipesHeader == null || ipesHeader.isBlank() || !repository.esIpesActiva(ipesHeader)) {
            throw new SepDomainException(102, HttpStatus.FORBIDDEN, "IPES_NO_AUTORIZADA",
                    "La institución indicada en X-IPES-Entidad no está registrada o no se encuentra activa.");
        }

        if (!ipesHeader.equals(request.idEntidad())) {
            throw new SepDomainException(103, HttpStatus.FORBIDDEN, "SUPLANTACION_IPES",
                    "El encabezado X-IPES-Entidad no coincide con el campo idEntidad del JSON.");
        }

        // Paso 2: Aquí reviso si esta misma petición ya la había procesado antes (control de idempotencia BR-08)
        Optional<AutenticacionFeaResponse> respuestaPrevia =
                repository.buscarPorIdempotencia(ipesHeader, request.idempotencyKey());
        if (respuestaPrevia.isPresent()) {
            log.info("[traceId={}] Reintento idempotente detectado para idEntidad={} key={}",
                    traceId, ipesHeader, request.idempotencyKey());
            return respuestaPrevia.get();
        }

        // Paso 3: Aquí decodifico el archivo XML que viene en Base64 y reviso su tamaño
        byte[] xmlBytes = decodificarBase64(request.xmlDecBase64());
        if (xmlBytes.length > properties.getMaxPayloadBytes()) {
            throw new SepDomainException(105, HttpStatus.PAYLOAD_TOO_LARGE, "CONTROL_PERIMETRAL",
                    "El archivo XML decodificado supera el máximo permitido de 5 MB.");
        }

        // Paso 4: Aquí calculo la huella SHA-256 del XML para asegurarme de que no se alteró en el camino
        String sha256Calculado = calcularSha256Hex(xmlBytes);
        if (!sha256Calculado.equalsIgnoreCase(request.sha256Xml())) {
            throw new SepDomainException(204, HttpStatus.BAD_REQUEST, "INTEGRIDAD_SHA256",
                    "La huella sha256Xml enviada no coincide con el contenido real del XML decodificado.");
        }

        // Paso 5: Aquí paso el XML por mi validador anti-XXE y por el esquema oficial XSD v3.0
        String xmlTexto = new String(xmlBytes, StandardCharsets.UTF_8);
        Document documentoXml = xmlXsdValidator.validarYParsear(xmlTexto);

        // Paso 6: Aquí reviso las reglas académicas, los catálogos de la SEP y la identidad cruzada (BR-03)
        reglasNegocioValidator.validarReglas(documentoXml, ipesHeader);

        // Paso 7: Si todo salió bien, aquí genero el Folio de Transacción FEA y el acuse de Fase 1
        String fechaCorta = LocalDate.now().format(DateTimeFormatter.BASIC_ISO_DATE);
        String sufijo = UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        String folioFea = "FEA-" + fechaCorta + "-" + sufijo;
        String acuse = "ACU-SEP-" + sufijo;

        AutenticacionFeaResponse respuesta = new AutenticacionFeaResponse(
            0, // 0 = Ok según la Especificación Técnica SEP v3.0
            "Recepción, validación XSD v3.0 y reglas de negocio SEP completadas correctamente (Iteración 1).",
            folioFea,
            acuse,
            traceId,
            Instant.now().toString()
        );

        // Aquí guardo la respuesta por si la escuela pierde conexión y me vuelve a mandar el mismo trámite
        repository.guardarResultadoIdempotente(ipesHeader, request.idempotencyKey(), respuesta);

        log.info("[traceId={}] XML validado correctamente para IPES={} folioControl={} folioFEA={}",
                traceId, ipesHeader, request.folioControl(), folioFea);

        return respuesta;
    }

    private byte[] decodificarBase64(String base64Texto) {
        try {
            return Base64.getDecoder().decode(base64Texto.trim());
        } catch (IllegalArgumentException e) {
            throw new SepDomainException(201, HttpStatus.BAD_REQUEST, "BASE64_INVALIDO",
                    "El campo xmlDecBase64 no tiene un formato Base64 válido.");
        }
    }

    private String calcularSha256Hex(byte[] datos) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(datos);
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new SepDomainException(500, HttpStatus.INTERNAL_SERVER_ERROR, "ERROR_CRIPTOGRAFICO",
                    "No está disponible el algoritmo SHA-256 en este entorno Java.");
        }
    }
}
