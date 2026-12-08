package mx.sep.dec.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import mx.sep.dec.dto.AutenticacionFeaRequest;
import mx.sep.dec.dto.AutenticacionFeaResponse;
import mx.sep.dec.security.TraceIdFilter;
import mx.sep.dec.service.AutenticacionFeaService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

/**
 * Aquí expongo las rutas HTTP de mi Componente SEP para que las escuelas (o Postman)
 * puedan mandar sus certificados XML v3.0 a validar.
 */
@RestController
@RequestMapping("/api/v1/sep/dec")
@Tag(name = "Componente SEP - DEC v3.0 (Iteración 1)", description = "Recepción segura de XML, validación XSD v3.0 y reglas de negocio SEP")
public class DecCertificacionController {

    private final AutenticacionFeaService autenticacionFeaService;

    public DecCertificacionController(AutenticacionFeaService autenticacionFeaService) {
        this.autenticacionFeaService = autenticacionFeaService;
    }

    @GetMapping("/estado")
    @Operation(summary = "Revisar que el componente SEP esté encendido y respondiendo")
    public ResponseEntity<Map<String, Object>> consultarEstado(HttpServletRequest request) {
        // Aquí devuelvo un mensaje sencillo para confirmar rápido que el servidor levantó bien
        String traceId = String.valueOf(request.getAttribute(TraceIdFilter.TRACE_ID_ATTR));
        return ResponseEntity.ok(Map.of(
            "servicio", "Componente de Certificación Electrónica SEP (DEC v3.0)",
            "iteracion", "Iteración 1 (TS-11) — Recepción y Validación XSD/OWASP",
            "estatus", "ACTIVO",
            "traceId", traceId,
            "timestampUtc", Instant.now().toString()
        ));
    }

    @PostMapping("/autenticacion-fea")
    @Operation(summary = "Fase 1: Recibir XML DEC v3.0 en Base64, validar XSD, reglas SEP y protecciones OWASP")
    public ResponseEntity<AutenticacionFeaResponse> autenticarXmlFea(
            @RequestHeader(value = "X-API-Key", required = false) String apiKey,
            @RequestHeader(value = "X-IPES-Entidad", required = false) String idEntidadHeader,
            @Valid @RequestBody AutenticacionFeaRequest body,
            HttpServletRequest request) {

        // Aquí saco el traceId que puso mi filtro al inicio y mando el trámite a la capa de servicio
        String traceId = String.valueOf(request.getAttribute(TraceIdFilter.TRACE_ID_ATTR));
        AutenticacionFeaResponse respuesta =
                autenticacionFeaService.procesarFase1(body, apiKey, idEntidadHeader, traceId);

        return ResponseEntity.ok(respuesta);
    }
}
