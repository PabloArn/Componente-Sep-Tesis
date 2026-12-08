package mx.sep.dec.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Aquí defino los datos exactos que debe enviarme una escuela (IPES) en la Fase 1.
 * Uso anotaciones de validación para rechazar rápido cualquier campo vacío o mal formado.
 */
public record AutenticacionFeaRequest(

    @NotBlank(message = "El campo idEntidad es obligatorio.")
    @Size(max = 20, message = "El campo idEntidad no puede pasar de 20 caracteres.")
    String idEntidad,

    @NotBlank(message = "El campo folioControl es obligatorio.")
    @Size(max = 40, message = "El campo folioControl no puede pasar de 40 caracteres.")
    @Pattern(regexp = "^[^|]+$", message = "El campo folioControl no puede contener el carácter '|'.")
    String folioControl,

    @NotBlank(message = "El campo idempotencyKey es obligatorio para evitar duplicados.")
    @Size(max = 64, message = "El campo idempotencyKey es demasiado largo.")
    String idempotencyKey,

    @NotBlank(message = "El campo sha256Xml es obligatorio para verificar integridad.")
    @Pattern(regexp = "^[0-9a-fA-F]{64}$", message = "El campo sha256Xml debe ser un hash hexadecimal de 64 caracteres.")
    String sha256Xml,

    @NotBlank(message = "El campo xmlDecBase64 es obligatorio.")
    String xmlDecBase64
) {}
