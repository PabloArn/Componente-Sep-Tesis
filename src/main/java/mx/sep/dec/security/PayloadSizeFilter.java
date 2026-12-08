package mx.sep.dec.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import mx.sep.dec.config.SchemaPathProperties;
import mx.sep.dec.dto.ErrorSepResponse;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;

/**
 * Aquí reviso el tamaño de los archivos antes de dejarlos pasar al resto del sistema.
 * Si alguien intenta mandar un paquete gigante (> 5 MB), lo freno de inmediato (BR-04 / ASVS V13.1).
 */
@Component
@Order(2)
public class PayloadSizeFilter extends OncePerRequestFilter {

    private final SchemaPathProperties properties;
    private final ObjectMapper objectMapper;

    public PayloadSizeFilter(SchemaPathProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        // Aquí comparo el tamaño anunciado de la petición contra mi límite permitido
        long contentLength = request.getContentLengthLong();
        if (contentLength > properties.getMaxPayloadBytes()) {
            String traceId = String.valueOf(request.getAttribute(TraceIdFilter.TRACE_ID_ATTR));
            ErrorSepResponse error = new ErrorSepResponse(
                105,
                HttpStatus.PAYLOAD_TOO_LARGE.value(),
                "CONTROL_PERIMETRAL",
                "El paquete enviado supera el límite máximo permitido de 5 MB por certificado.",
                traceId,
                Instant.now().toString()
            );
            response.setStatus(HttpStatus.PAYLOAD_TOO_LARGE.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write(objectMapper.writeValueAsString(error));
            return;
        }

        // Si el tamaño está dentro de lo normal, dejo que la petición continúe
        filterChain.doFilter(request, response);
    }
}
