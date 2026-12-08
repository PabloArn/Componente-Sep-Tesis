package mx.sep.dec.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Aquí leo las propiedades del archivo application.yml para no dejar rutas ni límites
 * escritos a mano dentro del código (ADR-03).
 */
@ConfigurationProperties(prefix = "sep.dec")
public class SchemaPathProperties {

    // Aquí guardo dónde está mi archivo XSD v3.0 saneado
    private String xsdPath = "classpath:schemas/IPESCertificado1_0.xsd";

    // Aquí defino el tamaño máximo permitido por petición (5 MB por defecto)
    private long maxPayloadBytes = 5_242_880L;

    // Aquí guardo la llave de pruebas para validar que solo escuelas autorizadas entren en esta iteración
    private String apiKeyPruebas = "SEP-DEV-KEY-2026";

    public String getXsdPath() {
        return xsdPath;
    }

    public void setXsdPath(String xsdPath) {
        this.xsdPath = xsdPath;
    }

    public long getMaxPayloadBytes() {
        return maxPayloadBytes;
    }

    public void setMaxPayloadBytes(long maxPayloadBytes) {
        this.maxPayloadBytes = maxPayloadBytes;
    }

    public String getApiKeyPruebas() {
        return apiKeyPruebas;
    }

    public void setApiKeyPruebas(String apiKeyPruebas) {
        this.apiKeyPruebas = apiKeyPruebas;
    }
}
