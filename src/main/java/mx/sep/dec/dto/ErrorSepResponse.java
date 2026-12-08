package mx.sep.dec.dto;

/**
 * Aquí defino el formato único de error que devuelvo cuando algo falla.
 * Nunca muestro rutas del servidor ni trazas técnicas, solo un código claro y el traceId (OWASP ASVS V7.4).
 */
public record ErrorSepResponse(
    int estadoAutenticacion,
    int codigoHttp,
    String categoria,
    String mensaje,
    String traceId,
    String timestampUtc
) {}
