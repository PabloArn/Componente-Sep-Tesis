package mx.sep.dec.dto;

/**
 * Aquí armo la respuesta exitosa que le devuelvo a la escuela cuando su XML pasa todas las revisiones.
 * Recuerdo que para la SEP, el valor estadoAutenticacion = 0 significa que todo salió bien.
 */
public record AutenticacionFeaResponse(
    int estadoAutenticacion,
    String mensaje,
    String folioTransaccionFEA,
    String acuseRecepcion,
    String traceId,
    String timestampUtc
) {}
