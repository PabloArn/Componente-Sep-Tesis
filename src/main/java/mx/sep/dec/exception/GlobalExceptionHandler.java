package mx.sep.dec.exception;

import jakarta.servlet.http.HttpServletRequest;
import mx.sep.dec.dto.ErrorSepResponse;
import mx.sep.dec.security.TraceIdFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.time.Instant;
import java.util.stream.Collectors;

/**
 * Aquí atrapo cualquier error que ocurra en el sistema para devolver siempre una respuesta limpia
 * en JSON, sin filtrar detalles internos del código ni del servidor (OWASP ASVS V7.4).
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(SepDomainException.class)
    public ResponseEntity<ErrorSepResponse> manejarErrorDeDominio(SepDomainException ex, HttpServletRequest request) {
        String traceId = obtenerTraceId(request);
        // Aquí dejo el registro interno del rechazo para auditoría
        log.warn("[traceId={}] Rechazo SEP codigo={} categoria={} motivo={}",
                traceId, ex.getCodigoSep(), ex.getCategoria(), ex.getMessage());

        ErrorSepResponse body = new ErrorSepResponse(
            ex.getCodigoSep(),
            ex.getHttpStatus().value(),
            ex.getCategoria(),
            ex.getMessage(),
            traceId,
            Instant.now().toString()
        );
        return ResponseEntity.status(ex.getHttpStatus()).body(body);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorSepResponse> manejarErroresDeCampos(MethodArgumentNotValidException ex, HttpServletRequest request) {
        String traceId = obtenerTraceId(request);
        // Aquí junto en un solo texto los campos que venían vacíos o con formato incorrecto
        String detalle = ex.getBindingResult().getFieldErrors().stream()
                .map(err -> err.getField() + ": " + err.getDefaultMessage())
                .collect(Collectors.joining("; "));

        ErrorSepResponse body = new ErrorSepResponse(
            205,
            HttpStatus.BAD_REQUEST.value(),
            "VALIDACION_SOLICITUD",
            "Los datos de la petición están incompletos o tienen formato inválido: " + detalle,
            traceId,
            Instant.now().toString()
        );
        return ResponseEntity.badRequest().body(body);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ErrorSepResponse> manejarJsonMalFormado(HttpMessageNotReadableException ex, HttpServletRequest request) {
        String traceId = obtenerTraceId(request);
        ErrorSepResponse body = new ErrorSepResponse(
            206,
            HttpStatus.BAD_REQUEST.value(),
            "JSON_INVALIDO",
            "El cuerpo de la petición no es un JSON válido.",
            traceId,
            Instant.now().toString()
        );
        return ResponseEntity.badRequest().body(body);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorSepResponse> manejarErrorInesperado(Exception ex, HttpServletRequest request) {
        String traceId = obtenerTraceId(request);
        // Aquí guardo el error técnico solo en el log interno, pero al usuario le mando un mensaje seguro
        log.error("[traceId={}] Error interno inesperado en el componente SEP", traceId, ex);

        ErrorSepResponse body = new ErrorSepResponse(
            500,
            HttpStatus.INTERNAL_SERVER_ERROR.value(),
            "ERROR_INTERNO",
            "Ocurrió un error interno al procesar la solicitud. Conserva tu traceId para soporte.",
            traceId,
            Instant.now().toString()
        );
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(body);
    }

    private String obtenerTraceId(HttpServletRequest request) {
        Object attr = request.getAttribute(TraceIdFilter.TRACE_ID_ATTR);
        return attr != null ? attr.toString() : "SIN-TRACE-ID";
    }
}
