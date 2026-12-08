package mx.sep.dec.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

/**
 * Aquí le pongo un identificador único (traceId) a cada petición que llega al sistema.
 * Esto me sirve para rastrear cualquier operación o error sin mostrar datos internos.
 */
@Component
@Order(1)
public class TraceIdFilter extends OncePerRequestFilter {

    public static final String TRACE_ID_HEADER = "X-Trace-Id";
    public static final String TRACE_ID_ATTR = "traceId";

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        // Aquí reviso si la escuela ya mandó un X-Trace-Id; si no, yo le creo uno nuevo
        String traceId = request.getHeader(TRACE_ID_HEADER);
        if (traceId == null || traceId.isBlank()) {
            traceId = UUID.randomUUID().toString();
        }

        // Aquí guardo el traceId para usarlo en el resto del flujo y lo devuelvo en la respuesta
        request.setAttribute(TRACE_ID_ATTR, traceId);
        response.setHeader(TRACE_ID_HEADER, traceId);
        MDC.put(TRACE_ID_ATTR, traceId);

        try {
            filterChain.doFilter(request, response);
        } finally {
            // Aquí limpio el registro temporal al terminar la petición para no mezclar datos entre usuarios
            MDC.remove(TRACE_ID_ATTR);
        }
    }
}
